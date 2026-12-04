import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";

import {
  FirewallBlockedError,
  getRuntime,
  protect,
  runWithContext,
  shutdown,
} from "../dist/index.js";
import { checkSink } from "../dist/fail-open.js";

function startMockIngestServer() {
  const events = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks);
        const decoded =
          req.headers["content-encoding"] === "gzip"
            ? zlib.gunzipSync(raw).toString("utf8")
            : raw.toString("utf8");
        const parsed = JSON.parse(decoded);
        if (req.url === "/api/v1/firewall/events" && Array.isArray(parsed.events)) {
          events.push(...parsed.events);
        }
      } catch {
        // Ignore parse errors for non-event endpoints.
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"status":"ok"}');
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        events,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

function startHangingTcpServer() {
  const sockets = new Set();
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((r) => {
            for (const s of sockets) s.destroy();
            server.close(() => r());
          }),
      });
    });
  });
}

function runSqliCheck(val) {
  return runWithContext(
    { method: "GET", route: "/users/search", req: { query: { name: val } } },
    () => {
      try {
        checkSink({
          sinkKind: "sql",
          sinkPackage: "better-sqlite3",
          sinkOperation: "prepare.all",
          dialect: "sqlite",
          payload: `SELECT name FROM users WHERE name = '${val}'`,
        });
        return "allowed";
      } catch (err) {
        if (err instanceof FirewallBlockedError) {
          return "blocked";
        }
        throw err;
      }
    },
  );
}

test("Node shutdown flushes pending events under 500ms when Zasp is healthy", async () => {
  const srv = await startMockIngestServer();
  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevFlush = process.env.ZASP_FLUSH_INTERVAL_MS;
  const prevPolicy = process.env.ZASP_FIREWALL_POLICY_FILE;
  try {
    process.env.ZASP_URL = srv.url;
    process.env.ZASP_TOKEN = "zasp_sensor_v1.node_shutdown_ok";
    process.env.ZASP_FLUSH_INTERVAL_MS = "10000";
    delete process.env.ZASP_FIREWALL_POLICY_FILE;

    const rt = getRuntime();
    rt.stopReporter();
    rt.stopPolicyWatcher();
    rt.protected = false;
    protect();

    assert.equal(runSqliCheck("alice"), "allowed");
    assert.equal(runSqliCheck("' OR '1'='1"), "blocked");
    assert.equal(runSqliCheck("' UNION SELECT 'x"), "blocked");

    const t0 = performance.now();
    await shutdown(500);
    const elapsedMs = performance.now() - t0;

    assert.ok(elapsedMs <= 500, `Healthy shutdown took ${elapsedMs.toFixed(1)}ms (> 500ms)`);
    assert.ok(srv.events.length >= 2, `Expected >= 2 events flushed, got ${srv.events.length}`);
  } finally {
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevFlush === undefined) delete process.env.ZASP_FLUSH_INTERVAL_MS;
    else process.env.ZASP_FLUSH_INTERVAL_MS = prevFlush;
    if (prevPolicy === undefined) delete process.env.ZASP_FIREWALL_POLICY_FILE;
    else process.env.ZASP_FIREWALL_POLICY_FILE = prevPolicy;
    await srv.close();
  }
});

test("Node shutdown is strictly bounded at <= 500ms when Zasp hangs", async () => {
  const hanging = await startHangingTcpServer();
  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevFlush = process.env.ZASP_FLUSH_INTERVAL_MS;
  const prevPolicy = process.env.ZASP_FIREWALL_POLICY_FILE;
  try {
    process.env.ZASP_URL = hanging.url;
    process.env.ZASP_TOKEN = "zasp_sensor_v1.node_shutdown_hang";
    process.env.ZASP_FLUSH_INTERVAL_MS = "50";
    delete process.env.ZASP_FIREWALL_POLICY_FILE;

    const rt = getRuntime();
    rt.stopReporter();
    rt.stopPolicyWatcher();
    rt.protected = false;
    protect();

    assert.equal(runSqliCheck("' OR '1'='1"), "blocked");

    await new Promise((r) => setTimeout(r, 80));

    const t0 = performance.now();
    await shutdown(500);
    const elapsedMs = performance.now() - t0;

    assert.ok(elapsedMs <= 500, `Stalled shutdown exceeded 500ms: ${elapsedMs.toFixed(1)}ms`);
  } finally {
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevFlush === undefined) delete process.env.ZASP_FLUSH_INTERVAL_MS;
    else process.env.ZASP_FLUSH_INTERVAL_MS = prevFlush;
    if (prevPolicy === undefined) delete process.env.ZASP_FIREWALL_POLICY_FILE;
    else process.env.ZASP_FIREWALL_POLICY_FILE = prevPolicy;
    await hanging.close();
  }
});

test("Node live policy reload handles rapid block/monitor/invalid toggles under traffic", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-reload-"));
  const policyPath = path.join(tmpDir, "zasp-firewall.toml");
  fs.writeFileSync(policyPath, '[firewall]\nmode = "block"\n', "utf8");

  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevPolicy = process.env.ZASP_FIREWALL_POLICY_FILE;
  const prevPoll = process.env.ZASP_POLICY_POLL_INTERVAL_MS;
  try {
    delete process.env.ZASP_URL;
    delete process.env.ZASP_TOKEN;
    process.env.ZASP_FIREWALL_POLICY_FILE = policyPath;
    process.env.ZASP_POLICY_POLL_INTERVAL_MS = "25";

    const rt = getRuntime();
    rt.stopReporter();
    rt.stopPolicyWatcher();
    rt.protected = false;
    protect();

    let seenBlocked = 0;
    let seenMonitored = 0;
    let benignOk = 0;
    let running = true;

    const trafficLoop = (async () => {
      while (running) {
        assert.equal(runSqliCheck("alice"), "allowed");
        benignOk += 1;
        const r = runSqliCheck("' OR '1'='1");
        if (r === "blocked") seenBlocked += 1;
        else seenMonitored += 1;
        await new Promise((res) => setTimeout(res, 2));
      }
    })();

    const transitions = [
      '[firewall]\nmode = "monitor"\n',
      "invalid = = [[\n",
      '[firewall]\nmode = "block"\n',
      '[firewall]\nmode = "monitor"\n',
      "bad_toml = [[[\n",
      '[firewall]\nmode = "block"\n',
    ];
    for (const content of transitions) {
      fs.writeFileSync(policyPath, content, "utf8");
      await new Promise((r) => setTimeout(r, 80));
    }

    running = false;
    await trafficLoop;
    await shutdown(500);

    assert.ok(benignOk > 20);
    assert.ok(seenBlocked > 0);
    assert.ok(seenMonitored > 0);
    assert.equal(rt.effectiveMode, "block");
    assert.ok(rt.policyErrorCount >= 2);
  } finally {
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevPolicy === undefined) delete process.env.ZASP_FIREWALL_POLICY_FILE;
    else process.env.ZASP_FIREWALL_POLICY_FILE = prevPolicy;
    if (prevPoll === undefined) delete process.env.ZASP_POLICY_POLL_INTERVAL_MS;
    else process.env.ZASP_POLICY_POLL_INTERVAL_MS = prevPoll;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
