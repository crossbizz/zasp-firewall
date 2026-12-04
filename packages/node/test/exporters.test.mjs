import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";
import {
  CompositeExporter,
  ExporterRegistry,
  FirewallBlockedError,
  FirewallHttpExporter,
  JsonlFileExporter,
  protect,
} from "../dist/index.js";
import { RequestContext, runWithContext } from "../dist/context.js";
import { getRuntime } from "../dist/runtime.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function findPython() {
  const candidates = [
    path.join(REPO_ROOT, ".venv/bin/python"),
    path.join(REPO_ROOT, ".venv/Scripts/python.exe"),
    process.env.PYTHON,
    process.platform === "win32" ? "python" : "python3",
  ].filter(Boolean);
  for (const cand of candidates) {
    if (!cand.includes(path.sep) && !cand.includes("/")) return cand;
    if (fs.existsSync(cand)) return cand;
  }
  return process.platform === "win32" ? "python" : "python3";
}

function startMockZasp(token) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      findPython(),
      [
        "-c",
        `
import json, sys, time
from tools.mock_zasp.server import MockZaspServer
with MockZaspServer(valid_tokens={${JSON.stringify(token)}}) as srv:
    print(json.dumps({"url": srv.url}), flush=True)
    try:
        while True:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
`,
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, PYTHONPATH: REPO_ROOT },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let buf = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      proc.kill("SIGKILL");
      reject(new Error(`mock_zasp start timeout; stderr=${stderr}`));
    }, 10_000);
    proc.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    proc.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`mock_zasp exited early (${code}); stderr=${stderr}`));
    });
    proc.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const idx = buf.indexOf("\n");
      if (idx !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        const { url } = JSON.parse(buf.slice(0, idx));
        resolve({
          url,
          stop: () =>
            new Promise((res) => {
              if (proc.exitCode !== null) {
                res();
                return;
              }
              const killTimer = setTimeout(() => {
                try {
                  proc.kill("SIGKILL");
                } catch {}
                res();
              }, 3000);
              killTimer.unref?.();
              proc.once("exit", () => {
                clearTimeout(killTimer);
                res();
              });
              try {
                proc.kill("SIGTERM");
              } catch {
                clearTimeout(killTimer);
                res();
              }
            }),
        });
      }
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
  });
}

function runE2eWorkload(rt, sqliInput = "' OR '1'='1") {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)");
  db.prepare("INSERT INTO items (name) VALUES (?)").run("widget");

  // 1. Attack blocked -> buffers event.
  const attackCtx = new RequestContext({
    requestId: "req_node_exp_attack",
    method: "GET",
    route: "/items",
    inputs: [{ source: "query", path: "q", value: sqliInput }],
  });
  attackCtx.userId = "usr_node_exp";
  attackCtx.userRole = "analyst";
  runWithContext(attackCtx, () => {
    assert.throws(
      () => db.prepare(`SELECT name FROM items WHERE name = '${sqliInput}'`).all(),
      (err) => err instanceof FirewallBlockedError,
    );
  });

  // 2. Benign parameterized query allowed.
  const benignCtx = new RequestContext({
    requestId: "req_node_exp_benign",
    method: "GET",
    route: "/items",
    inputs: [{ source: "query", path: "q", value: "widget" }],
  });
  runWithContext(benignCtx, () => {
    const rows = db.prepare("SELECT name FROM items WHERE name = ?").all("widget");
    assert.equal(rows.length, 1);
  });
  db.close();

  // 3. Discovery entries for inventory export.
  rt.recordModelCall("openai", "gpt-4o-mini");
  rt.recordMcpServer("github-mcp", "stdio", ["list_issues"]);
}

test("same E2E suite passes through FirewallHttpExporter and JsonlFileExporter", async () => {
  protect();
  const rt = getRuntime();
  rt.stopReporter();
  rt.stopPolicyWatcher();

  // --- Adapter 1: FirewallHttpExporter against live mock_zasp ---
  const token = "tok-node-exp-http";
  const mock = await startMockZasp(token);
  try {
    process.env.ZASP_URL = mock.url;
    process.env.ZASP_TOKEN = token;
    delete process.env.ZASP_FIREWALL_LOG_FILE;
    delete process.env.ZASP_FIREWALL_POLICY_FILE;
    rt.reloadEnvConfig();
    rt.setExporter(new FirewallHttpExporter({ baseUrl: mock.url, token, timeoutMs: 3000 }));
    rt.drainEventBatch(100);

    runE2eWorkload(rt);
    assert.equal(await rt.flushReporter(), true);
    assert.equal(await rt.flushHeartbeat(), true);
    assert.equal(await rt.flushInventory(), true);

    const stateResp = await fetch(`${mock.url}/_mock/state`);
    const state = await stateResp.json();
    assert.ok(state.events_count >= 1);
    assert.ok(state.heartbeats_count >= 1);
    assert.ok(state.inventories_count >= 1);
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
  } finally {
    await mock.stop();
  }

  // --- Adapter 2: JsonlFileExporter with zero network & privacy checks ---
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-node-exp-"));
  const jsonlPath = path.join(tmpDir, "events.jsonl");
  const secretToken = "zasp_live_node_jsonl_secret_999";
  const canarySql = "ZASP_CANARY_SQL_LITERAL_998877";
  try {
    delete process.env.ZASP_URL;
    delete process.env.ZASP_TOKEN;
    process.env.ZASP_FIREWALL_LOG_FILE = jsonlPath;
    rt.reloadEnvConfig();
    rt.setExporter(new JsonlFileExporter({ filePath: jsonlPath, tokenToRedact: secretToken }));
    rt.drainEventBatch(100);

    runE2eWorkload(rt, `' OR name = '${canarySql}'--`);
    assert.equal(await rt.flushReporter(), true);
    assert.equal(await rt.flushHeartbeat(), true);
    assert.equal(await rt.flushInventory(), true);

    const raw = fs.readFileSync(jsonlPath, "utf8");
    assert.ok(!raw.includes(secretToken), "secret token leaked into JSONL file");
    assert.ok(!raw.includes(canarySql), "SQL canary leaked into JSONL file");

    const lines = raw
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l));
    const kinds = new Set(lines.map((r) => r.kind));
    assert.deepEqual(kinds, new Set(["events", "heartbeat", "inventory"]));

    const evLine = lines.find((r) => r.kind === "events");
    assert.equal(evLine.schema, "zasp.firewall.events/v1");
    assert.ok(evLine.events.length >= 1);
    assert.equal(evLine.events[0].evidence, undefined);

    const hbLine = lines.find((r) => r.kind === "heartbeat");
    assert.equal(hbLine.schema, "zasp.firewall.heartbeat/v1");
    assert.equal(hbLine.agent.language, "node");

    const invLine = lines.find((r) => r.kind === "inventory");
    assert.equal(invLine.schema, "zasp.firewall.inventory/v1");
    assert.ok(invLine.models.some((m) => m.provider === "openai" && m.model === "gpt-4o-mini"));
  } finally {
    rt.setExporter(undefined);
    delete process.env.ZASP_FIREWALL_LOG_FILE;
    delete process.env.ZASP_URL;
    delete process.env.ZASP_TOKEN;
    rt.reloadEnvConfig();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CompositeExporter deduplicates file writes on HTTP retry and ExporterRegistry supports plugins", async () => {
  protect();
  const rt = getRuntime();
  rt.stopReporter();

  const registry = new ExporterRegistry();
  assert.ok(registry.names().includes("firewall_http"));
  assert.ok(registry.names().includes("jsonl_file"));

  const customSeen = [];
  registry.register("custom_third_adapter", () => ({
    name: "custom_third_adapter",
    async exportEvents(batch) {
      customSeen.push(batch);
      return { status: "ok" };
    },
    async exportHeartbeat() {
      return { status: "ok" };
    },
    async exportInventory() {
      return { status: "ok" };
    },
    close() {},
  }));
  const custom = registry.create("custom_third_adapter");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-node-comp-"));
  const jsonlPath = path.join(tmpDir, "composite.jsonl");
  const token = "tok-node-comp";
  const mock = await startMockZasp(token);
  try {
    await fetch(`${mock.url}/_mock/faults`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "/api/v1/firewall/events", status: 503, remaining: 1 }),
    });

    const composite = new CompositeExporter([
      new FirewallHttpExporter({ baseUrl: mock.url, token, timeoutMs: 3000 }),
      new JsonlFileExporter({ filePath: jsonlPath }),
      custom,
    ]);
    rt.setExporter(composite);
    rt.drainEventBatch(100);

    runE2eWorkload(rt);
    assert.equal(await rt.flushReporter(), false);
    assert.equal(await rt.flushReporter(), true);

    const state = await (await fetch(`${mock.url}/_mock/state`)).json();
    assert.equal(state.events_count, 1);

    const eventLines = fs
      .readFileSync(jsonlPath, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === "events");
    assert.equal(eventLines.length, 1);
    assert.equal(customSeen.length, 1);
  } finally {
    rt.setExporter(undefined);
    await mock.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
