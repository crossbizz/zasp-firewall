import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";
import { FirewallBlockedError, protect } from "../dist/index.js";
import { RequestContext, runWithContext } from "../dist/context.js";
import { EventReporter } from "../dist/reporter.js";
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
import json, time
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
      reject(new Error(`mock_zasp timeout: ${stderr}`));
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
      reject(new Error(`mock_zasp exited early (${code}): ${stderr}`));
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

test("Node heartbeat & inventory report dropped events, disabled hooks, unsupported versions, and models/MCP", async () => {
  protect();
  const rt = getRuntime();
  rt.stopReporter();
  rt.stopPolicyWatcher();
  rt.setExporter(undefined);
  rt.resetCircuitBreaker();

  const token = "zasp_sensor_v1.hb_inv_secret_token_node";
  const mock = await startMockZasp(token);
  try {
    process.env.ZASP_URL = mock.url;
    process.env.ZASP_TOKEN = token;
    process.env.ZASP_SERVICE = "orders-api-node";
    delete process.env.ZASP_FIREWALL_POLICY_FILE;
    delete process.env.ZASP_FIREWALL_LOG_FILE;
    rt.reloadEnvConfig();

    // Small event buffer capacity (2) so flooding triggers real dropped events.
    rt.applyPolicyToml(
      '[firewall]\nmode = "block"\n[limits]\nevent_buffer_capacity = 2\n',
      "test:small_buffer",
    );
    rt.drainEventBatch(100);

    // 1. Flood 6 SQLi blocks into capacity-2 EventBuffer -> at least 4 dropped events!
    const db = new Database(":memory:");
    db.exec("CREATE TABLE t (x TEXT)");
    for (let i = 0; i < 6; i += 1) {
      const ctx = new RequestContext({
        requestId: `req_node_hb_flood_${i}`,
        method: "GET",
        route: "/flood",
        inputs: [{ source: "query", path: "q", value: "' OR '1'='1" }],
      });
      runWithContext(ctx, () => {
        assert.throws(
          () => db.prepare("SELECT * FROM t WHERE x = '' OR '1'='1'").all(),
          (err) => err instanceof FirewallBlockedError,
        );
      });
    }
    db.close();

    // 2. Trip circuit breaker on a hook so heartbeat reports `disabled_errors` + reason.
    rt.registerHook("mysql2", "3.11.0");
    for (let i = 0; i < 5; i += 1) {
      rt.recordHookFailure("mysql2", "injected_node_breaker_fault");
    }

    // 3. Record an unsupported driver version.
    rt.recordHookStatus("pg", "7.0.0", "unsupported_version", ">=8.0.0,<9.0.0");

    // 4. Record LLM models (OpenAI, Anthropic, Bedrock) and MCP servers with canary in CLI/URL.
    rt.recordModelCall("openai", "gpt-4o");
    rt.recordModelCall("anthropic", "claude-3-5-sonnet-20241022");
    rt.recordModelCall("bedrock", "anthropic.claude-3-5-sonnet-20241022-v2:0");
    rt.recordMcpServer(
      "/usr/local/bin/github-mcp --api-key AKIAIOSFODNN7EXAMPLE",
      "stdio",
      ["list_issues", "read_file"],
    );
    rt.recordMcpServer(
      "https://user:AKIAIOSFODNN7EXAMPLE@mcp.internal.example:8443/sse?token=secret",
      "http",
      ["query_docs"],
    );

    assert.equal(await rt.flushHeartbeat(), true);
    assert.equal(await rt.flushInventory(), true);

    const state = await (await fetch(`${mock.url}/_mock/state`)).json();
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
    assert.ok(state.heartbeats_count >= 1);
    assert.ok(state.inventories_count >= 1);
    assert.ok(Array.isArray(state.heartbeats) && state.heartbeats.length >= 1);

    const hb = state.heartbeats[state.heartbeats.length - 1];
    assert.equal(hb.service, "orders-api-node");
    assert.equal(hb.mode, "block");
    assert.ok(hb.stats.events_dropped >= 4, `expected >=4 dropped, got ${hb.stats.events_dropped}`);
    assert.ok(
      hb.stats.sinks.some((s) => s.kind === "sql" && s.blocked >= 1),
      `expected sql sink stats in ${JSON.stringify(hb.stats.sinks)}`,
    );
    assert.equal(hb.policy.rules.sql_injection, "block");

    const hooksByPkg = new Map(hb.hooks.map((h) => [h.package, h]));
    assert.equal(hooksByPkg.get("mysql2")?.state, "disabled_errors");
    assert.equal(hooksByPkg.get("mysql2")?.reason, "injected_node_breaker_fault");
    assert.equal(hooksByPkg.get("pg")?.state, "unsupported_version");
    assert.equal(hooksByPkg.get("pg")?.version, "7.0.0");
    assert.equal(hooksByPkg.get("pg")?.supported_range, ">=8.0.0,<9.0.0");

    const inv = state.inventories[state.inventories.length - 1];
    const modelPairs = new Set(inv.models.map((m) => `${m.provider}:${m.model}`));
    assert.ok(modelPairs.has("openai:gpt-4o"));
    assert.ok(modelPairs.has("anthropic:claude-3-5-sonnet-20241022"));
    assert.ok(modelPairs.has("bedrock:anthropic.claude-3-5-sonnet-20241022-v2:0"));

    const mcpIds = new Set(inv.mcp_servers.map((s) => s.identity));
    assert.ok(mcpIds.has("github-mcp"));
    assert.ok(mcpIds.has("mcp.internal.example:8443"));
    assert.ok(Array.isArray(inv.hooks) && inv.hooks.some((h) => h.package === "pg"));

    const serialized = JSON.stringify(hb) + JSON.stringify(inv);
    assert.ok(!serialized.includes(token));
    assert.ok(!serialized.includes("AKIAIOSFODNN7EXAMPLE"));
  } finally {
    rt.resetCircuitBreaker();
    delete process.env.ZASP_URL;
    delete process.env.ZASP_TOKEN;
    delete process.env.ZASP_SERVICE;
    rt.reloadEnvConfig();
    await mock.stop();
  }
});

test("Node periodic background heartbeat fires off hot path with unref timer", async () => {
  protect();
  const rt = getRuntime();
  rt.stopReporter();

  const token = "zasp_sensor_v1.hb_periodic_node";
  const mock = await startMockZasp(token);
  try {
    process.env.ZASP_URL = mock.url;
    process.env.ZASP_TOKEN = token;
    rt.reloadEnvConfig();

    const reporter = new EventReporter(rt, { flushIntervalMs: 40, heartbeatIntervalMs: 70 });
    reporter.start();
    try {
      const deadline = Date.now() + 3000;
      let count = 0;
      while (Date.now() < deadline) {
        const state = await (await fetch(`${mock.url}/_mock/state`)).json();
        count = state.heartbeats_count;
        if (count >= 2) break;
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(count >= 2, `expected >= 2 periodic heartbeats, got ${count}`);
    } finally {
      reporter.stop();
    }
  } finally {
    delete process.env.ZASP_URL;
    delete process.env.ZASP_TOKEN;
    rt.reloadEnvConfig();
    await mock.stop();
  }
});
