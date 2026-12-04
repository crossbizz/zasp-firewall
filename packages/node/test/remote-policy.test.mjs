import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  RemotePolicyPoller,
  getRuntime,
  protect,
  shutdown,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SECRET_TOKEN = "zasp_node_remote_secret_token_93";

function findPython() {
  if (process.env.PYTHON) return process.env.PYTHON;
  const winVenv = path.join(REPO_ROOT, ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winVenv)) return winVenv;
  const unixVenv = path.join(REPO_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(unixVenv)) return unixVenv;
  return process.platform === "win32" ? "python" : "python3";
}

async function startMockZasp(token = SECRET_TOKEN) {
  const proc = spawn(
    findPython(),
    [
      "-c",
      [
        "import json, sys, time",
        `sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})`,
        "from tools.mock_zasp.server import MockZaspServer",
        `srv = MockZaspServer(valid_tokens={${JSON.stringify(token)}})`,
        "srv.start()",
        'print(json.dumps({"url": srv.url}), flush=True)',
        "try:",
        "    while True: time.sleep(0.2)",
        "except KeyboardInterrupt:",
        "    pass",
        "finally:",
        "    srv.stop()",
      ].join("\n"),
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  const baseUrl = await new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`mock_zasp startup timed out; stderr=${stderr}`));
    }, 8000);
    proc.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      const nl = stdout.indexOf("\n");
      if (nl !== -1) {
        clearTimeout(timer);
        try {
          resolve(JSON.parse(stdout.slice(0, nl)).url);
        } catch (err) {
          reject(err);
        }
      }
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`mock_zasp exited early (${code}); stderr=${stderr}`));
    });
  });

  return {
    baseUrl,
    async setConfig(patch) {
      const resp = await fetch(`${baseUrl}/_mock/config`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      assert.equal(resp.status, 200);
      return resp.json();
    },
    async setFault(fault) {
      const resp = await fetch(`${baseUrl}/_mock/faults`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(fault),
      });
      assert.equal(resp.status, 200);
    },
    async summary() {
      const resp = await fetch(`${baseUrl}/_mock/state`);
      assert.equal(resp.status, 200);
      return resp.json();
    },
    async stop() {
      if (proc.exitCode !== null || proc.killed) {
        return;
      }
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            proc.kill("SIGKILL");
          } catch {}
          resolve();
        }, 3000);
        proc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
        proc.stdout?.destroy();
        proc.stderr?.destroy();
        proc.kill();
      });
    },
  };
}

function clearRemoteEnv() {
  for (const key of [
    "ZASP_URL",
    "ZASP_TOKEN",
    "ZASP_FIREWALL_REMOTE_POLICY",
    "ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS",
    "ZASP_FIREWALL_MODE",
    "ZASP_FIREWALL_DISABLED",
    "ZASP_FIREWALL_POLICY_FILE",
  ]) {
    delete process.env[key];
  }
}

test("remote policy polls 200+ETag, handles 304 with zero churn, and toggles kill_switch live", async () => {
  clearRemoteEnv();
  const mock = await startMockZasp();
  const runtime = getRuntime();
  runtime.reset();
  try {
    const cfg1 = await mock.setConfig({
      enabled: true,
      kill_switch: false,
      default_mode: "block",
      rules: {
        sql_injection: { mode: "monitor", failure_mode: "open" },
        shell_injection: { mode: "block", failure_mode: "open" },
      },
    });

    const poller = new RemotePolicyPoller(runtime, {
      baseUrl: mock.baseUrl,
      token: SECRET_TOKEN,
      intervalMs: 30_000,
      timeoutMs: 2_000,
    });

    // 1. Initial 200 OK fetches config + ETag and applies live rule mode change.
    const r1 = await poller.pollOnce();
    assert.equal(r1.status, "applied");
    assert.equal(r1.httpStatus, 200);
    assert.equal(r1.etag, cfg1.etag);
    assert.equal(runtime.policySource, "remote");
    assert.equal(runtime.configEtag, cfg1.etag);
    const reloadsAfterFirst = runtime.policyReloadCount;

    const eng = runtime.engine;
    assert.ok(eng);
    const sqliReq = {
      inputs: [{ source: "query", path: "id", value: "1 OR 1=1" }],
      sink_kind: "sql",
      dialect: "postgres",
      payload: "SELECT * FROM users WHERE id = 1 OR 1=1",
    };
    assert.equal(eng.check(sqliReq).action, "monitor");

    // 2. Second poll sends If-None-Match -> 304 Not Modified with zero churn.
    const r2 = await poller.pollOnce();
    assert.equal(r2.status, "not_modified");
    assert.equal(r2.httpStatus, 304);
    assert.equal(runtime.policyReloadCount, reloadsAfterFirst);
    const sum = await mock.summary();
    assert.ok(sum.config_304_count >= 1);

    // 3. Live rule update switches sql_injection back to block.
    await mock.setConfig({
      enabled: true,
      kill_switch: false,
      rules: { sql_injection: { mode: "block", failure_mode: "open" } },
    });
    const r3 = await poller.pollOnce();
    assert.equal(r3.status, "applied");
    assert.equal(runtime.policyReloadCount, reloadsAfterFirst + 1);
    assert.equal(eng.check(sqliReq).action, "block");

    // 4. Remote kill_switch: true disables blocking immediately.
    await mock.setConfig({ kill_switch: true, enabled: true });
    const r4 = await poller.pollOnce();
    assert.equal(r4.status, "applied");
    assert.equal(runtime.isKillSwitched(), true);
    assert.equal(runtime.effectiveMode, "off");
    assert.equal(eng.check(sqliReq).action, "allow");

    // 5. Remote kill_switch: false re-enables blocking immediately.
    await mock.setConfig({ kill_switch: false, enabled: true });
    const r5 = await poller.pollOnce();
    assert.equal(r5.status, "applied");
    assert.equal(runtime.isKillSwitched(), false);
    assert.equal(runtime.effectiveMode, "block");
    assert.equal(eng.check(sqliReq).action, "block");
  } finally {
    await shutdown(250);
    runtime.reset();
    await mock.stop();
    clearRemoteEnv();
  }
});

test("remote policy faults (503, 429, malformed JSON, 401, unreachable) preserve policy and never leak token", async () => {
  clearRemoteEnv();
  const mock = await startMockZasp();
  const runtime = getRuntime();
  runtime.reset();

  const capturedLogs = [];
  const origWarn = console.warn;
  const origError = console.error;
  const origInfo = console.info;
  console.warn = (...args) => capturedLogs.push(args.join(" "));
  console.error = (...args) => capturedLogs.push(args.join(" "));
  console.info = (...args) => capturedLogs.push(args.join(" "));

  try {
    await mock.setConfig({
      enabled: true,
      kill_switch: false,
      rules: { sql_injection: { mode: "block", failure_mode: "open" } },
    });

    const poller = new RemotePolicyPoller(runtime, {
      baseUrl: mock.baseUrl,
      token: SECRET_TOKEN,
      intervalMs: 30_000,
      timeoutMs: 1_000,
    });
    assert.equal((await poller.pollOnce()).status, "applied");
    const prevEtag = runtime.configEtag;
    const prevReloads = runtime.policyReloadCount;
    const sqliReq = {
      inputs: [{ source: "query", path: "id", value: "1 OR 1=1" }],
      sink_kind: "sql",
      dialect: "postgres",
      payload: "SELECT * FROM users WHERE id = 1 OR 1=1",
    };

    // 503
    await mock.setFault({ path: "/api/v1/firewall/config", status: 503, remaining: 1 });
    const r503 = await poller.pollOnce();
    assert.equal(r503.status, "error");
    assert.equal(r503.httpStatus, 503);
    assert.equal(runtime.configEtag, prevEtag);
    assert.equal(runtime.policyReloadCount, prevReloads);
    assert.equal(runtime.engine.check(sqliReq).action, "block");

    // 429 with Retry-After
    await mock.setFault({
      path: "/api/v1/firewall/config",
      status: 429,
      retry_after: 3,
      remaining: 1,
    });
    const r429 = await poller.pollOnce();
    assert.equal(r429.status, "error");
    assert.equal(r429.httpStatus, 429);
    assert.equal(r429.retryAfterMs, 3000);
    assert.equal(runtime.policyReloadCount, prevReloads);

    // Malformed JSON
    await mock.setFault({
      path: "/api/v1/firewall/config",
      malformed_body: true,
      remaining: 1,
    });
    const rmal = await poller.pollOnce();
    assert.equal(rmal.status, "error");
    assert.equal(runtime.configEtag, prevEtag);
    assert.equal(runtime.policyReloadCount, prevReloads);

    // 401 unauthorized
    const badPoller = new RemotePolicyPoller(runtime, {
      baseUrl: mock.baseUrl,
      token: "wrong_node_token_never_leak",
      intervalMs: 30_000,
      timeoutMs: 1_000,
    });
    const r401 = await badPoller.pollOnce();
    assert.equal(r401.status, "error");
    assert.equal(r401.httpStatus, 401);

    // Unreachable
    const deadPoller = new RemotePolicyPoller(runtime, {
      baseUrl: "http://127.0.0.1:1",
      token: SECRET_TOKEN,
      intervalMs: 30_000,
      timeoutMs: 500,
    });
    const rdead = await deadPoller.pollOnce();
    assert.equal(rdead.status, "error");
    assert.equal(runtime.engine.check(sqliReq).action, "block");

    const allLogs = capturedLogs.join("\n");
    assert.ok(!allLogs.includes(SECRET_TOKEN), "ZASP_TOKEN leaked into logs");
    assert.ok(!allLogs.includes("wrong_node_token_never_leak"), "bad token leaked into logs");
  } finally {
    console.warn = origWarn;
    console.error = origError;
    console.info = origInfo;
    await shutdown(250);
    runtime.reset();
    await mock.stop();
    clearRemoteEnv();
  }
});

test("remote policy is strictly opt-in and background timer starts/stops cleanly", async () => {
  clearRemoteEnv();
  const runtime = getRuntime();
  runtime.reset();

  // Standalone app without ZASP_URL/ZASP_TOKEN starts no poller.
  protect();
  assert.equal(runtime.hasRemotePolicyPoller(), false);
  await shutdown(250);
  runtime.reset();

  const mock = await startMockZasp();
  try {
    // Even with ZASP_URL + ZASP_TOKEN, default without opt-in flag makes 0 config polls.
    process.env.ZASP_URL = mock.baseUrl;
    process.env.ZASP_TOKEN = SECRET_TOKEN;
    protect();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal((await mock.summary()).config_requests, 0);
    await shutdown(250);
    runtime.reset();

    // Opt-in via ZASP_FIREWALL_REMOTE_POLICY=1 polls live and stops on shutdown().
    await mock.setConfig({ kill_switch: true, enabled: true });
    process.env.ZASP_FIREWALL_REMOTE_POLICY = "1";
    process.env.ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS = "50";
    protect();

    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && !runtime.isKillSwitched()) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(runtime.isKillSwitched(), true);
    assert.ok((await mock.summary()).config_requests >= 1);
  } finally {
    await shutdown(250);
    runtime.reset();
    await mock.stop();
    clearRemoteEnv();
  }
});
