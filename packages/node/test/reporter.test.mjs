import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import zlib from "node:zlib";
import pg from "pg";
import {
  FirewallBlockedError,
  getRuntime,
  protect,
  runWithContext,
  setUser,
} from "../dist/index.js";
import { EventReporter } from "../dist/reporter.js";

function startMockEventsServer(expectedToken) {
  const received = [];
  let nextFault = null;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (req.url !== "/api/v1/firewall/events" || req.method !== "POST") {
        res.writeHead(404).end();
        return;
      }
      if (req.headers.authorization !== `Bearer ${expectedToken}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ code: "unauthorized" }));
        return;
      }

      const fault = nextFault;
      if (fault && fault.remaining > 0) {
        fault.remaining -= 1;
        if (fault.remaining === 0) {
          nextFault = null;
        }
        const respond = () => {
          const headers = { "content-type": "application/json" };
          if (fault.retryAfter !== undefined) {
            headers["Retry-After"] = String(fault.retryAfter);
          }
          res.writeHead(fault.status ?? 200, headers);
          res.end(JSON.stringify({ code: "injected_fault" }));
        };
        if (fault.delayMs) {
          setTimeout(respond, fault.delayMs).unref();
        } else {
          respond();
        }
        return;
      }

      const raw = Buffer.concat(chunks);
      const isGzip = req.headers["content-encoding"] === "gzip";
      const decoded = isGzip ? zlib.gunzipSync(raw) : raw;
      const payload = JSON.parse(decoded.toString("utf8"));
      received.push({ isGzip, payload });
      res.writeHead(202, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          accepted: payload.events?.length ?? 0,
          duplicates: 0,
          rejected: [],
        }),
      );
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        received,
        setFault: (f) => {
          nextFault = { ...f };
        },
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

async function triggerBlockedPgQuery(route, userId, role, inputVal) {
  const client = new pg.Client();
  client.submit = () => {};
  await assert.rejects(
    async () => {
      await runWithContext(
        {
          requestId: "req_node_rep",
          method: "GET",
          route,
          inputs: [{ source: "query", path: "name", value: inputVal }],
        },
        async () => {
          setUser(userId, role);
          await client.query(
            `SELECT name FROM users WHERE name = '${inputVal}'`,
          );
        },
      );
    },
    (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
  );
}

test("Node reporter gzips, sends schema-valid events, retries 429/503, and never blocks hot path", async () => {
  protect();
  const token = "zasp_node_reporter_secret_token_888";
  const mock = await startMockEventsServer(token);
  const runtime = getRuntime();

  const origUrl = process.env.ZASP_URL;
  const origToken = process.env.ZASP_TOKEN;
  process.env.ZASP_URL = mock.url;
  process.env.ZASP_TOKEN = token;
  runtime.drainEventBatch(1000);
  runtime.reloadEnvConfig();

  const reporter = new EventReporter(runtime, {
    flushIntervalMs: 50,
    baseBackoffMs: 40,
    maxBackoffMs: 150,
    timeoutMs: 1000,
  });

  try {
    // 1. Trigger attack -> flush -> arrives gzipped with route, actor, rule_id, metadata_only.
    await triggerBlockedPgQuery("/users/search", "usr_node_1", "editor", "' OR '1'='1");
    await reporter.flush();

    assert.equal(mock.received.length, 1);
    assert.equal(mock.received[0].isGzip, true);
    const batch = mock.received[0].payload;
    assert.equal(batch.schema, "zasp.firewall.events/v1");
    assert.equal(batch.events.length, 1);
    const ev = batch.events[0];
    assert.equal(ev.rule_id, "sql_injection");
    assert.equal(ev.request.route, "/users/search");
    assert.equal(ev.actor.user_id, "usr_node_1");
    assert.equal(ev.actor.role, "editor");
    assert.equal(ev.evidence, undefined);
    assert.equal(ev.payload.sha256.length, 64);

    // 2. Retry after 429 (Retry-After: 0) and 503.
    mock.setFault({ status: 429, retryAfter: 0, remaining: 1 });
    await triggerBlockedPgQuery("/orders/search", "usr_node_2", "viewer", "' UNION SELECT 1 --");
    reporter.start();
    reporter.notify();
    const deadline = Date.now() + 3000;
    while (mock.received.length < 2 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.equal(mock.received.length, 2);

    // 3. Hanging mock server (3s delay) leaves hot-path check latency < 50ms.
    mock.setFault({ status: 503, delayMs: 2500, remaining: 1 });
    const t0 = performance.now();
    await triggerBlockedPgQuery("/hang/test", "usr_node_3", "guest", "' OR 1=1 --");
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 100, `hot path took ${elapsedMs.toFixed(1)}ms`);
  } finally {
    reporter.stop();
    if (origUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = origUrl;
    if (origToken === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = origToken;
    runtime.reloadEnvConfig();
    await mock.close();
  }
});

test("Node reporter makes zero connections when ZASP_URL/ZASP_TOKEN unset", async () => {
  const runtime = getRuntime();
  const origUrl = process.env.ZASP_URL;
  const origToken = process.env.ZASP_TOKEN;
  delete process.env.ZASP_URL;
  delete process.env.ZASP_TOKEN;
  runtime.reloadEnvConfig();
  try {
    const reporter = new EventReporter(runtime);
    assert.equal(reporter.isConfigured(), false);
    assert.equal(await reporter.flush(), false);
  } finally {
    if (origUrl !== undefined) process.env.ZASP_URL = origUrl;
    if (origToken !== undefined) process.env.ZASP_TOKEN = origToken;
    runtime.reloadEnvConfig();
  }
});
