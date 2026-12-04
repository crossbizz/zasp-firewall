import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");

function runNodeProbe(script) {
  const env = { ...process.env };
  delete env.ZASP_URL;
  delete env.ZASP_TOKEN;
  const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: PKG_ROOT,
    env,
    encoding: "utf8",
    timeout: 20_000,
  });
  const lines = stdout
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  assert.ok(lines.length > 0, `Expected JSON line from probe, got empty output`);
  return JSON.parse(lines[lines.length - 1]);
}

function otelProbeScript(loadOrder) {
  return `
import http from "node:http";
import { createRequire } from "node:module";
const req = createRequire(import.meta.url);

const collectedSpans = [];
let sdk;

async function setupOtel() {
  const { NodeSDK } = req("@opentelemetry/sdk-node");
  const { HttpInstrumentation } = req("@opentelemetry/instrumentation-http");
  const { ExpressInstrumentation } = req("@opentelemetry/instrumentation-express");
  const processor = {
    onStart() {},
    onEnd(span) {
      collectedSpans.push(span.name);
    },
    shutdown() {
      return Promise.resolve();
    },
    forceFlush() {
      return Promise.resolve();
    },
  };
  sdk = new NodeSDK({
    autoDetectResources: false,
    metricReaders: [],
    spanProcessors: [processor],
    instrumentations: [new HttpInstrumentation(), new ExpressInstrumentation()],
  });
  sdk.start();
}

async function setupZasp() {
  const zasp = await import("./dist/index.js");
  zasp.protect();
  return zasp;
}

let zasp;
if (${JSON.stringify(loadOrder)} === "apm_first") {
  await setupOtel();
  zasp = await setupZasp();
} else {
  zasp = await setupZasp();
  await setupOtel();
}

const express = req("express");
zasp.hookExpressModule(express);
const Database = req("better-sqlite3");
zasp.hookBetterSqlite3Module(Database);

const db = new Database(":memory:");
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users (name) VALUES ('alice');");

const app = express();
app.get("/users/search", (reqObj, res) => {
  const name = String(reqObj.query.name ?? "");
  const rows = db.prepare(\`SELECT id, name FROM users WHERE name = '\${name}'\`).all();
  res.json({ rows: rows.map((r) => r.name) });
});

const server = await new Promise((resolve) => {
  const s = app.listen(0, "127.0.0.1", () => resolve(s));
});
const port = server.address().port;

const call = (p) =>
  new Promise((resolve, reject) => {
    http.get(\`http://127.0.0.1:\${port}\${p}\`, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode, body }));
    }).on("error", reject);
  });

const ok = await call("/users/search?name=alice");
const atk = await call("/users/search?name=" + encodeURIComponent("' OR '1'='1"));

server.closeAllConnections?.();
await new Promise((r) => server.close(() => r()));
await sdk.shutdown();

console.log(JSON.stringify({
  okStatus: ok.status,
  okBody: JSON.parse(ok.body),
  atkStatus: atk.status,
  spanCount: collectedSpans.length,
  spanNames: collectedSpans,
}));
`;
}

function sentryProbeScript(loadOrder) {
  return `
import http from "node:http";
import { createRequire } from "node:module";
const req = createRequire(import.meta.url);

const captured = [];
let Sentry;

async function setupSentry() {
  Sentry = req("@sentry/node");
  Sentry.init({
    dsn: "https://public@example.invalid/1",
    tracesSampleRate: 0,
    transport: () =>
      Sentry.createTransport({ recordDroppedEvent: () => {} }, async (request) => {
        captured.push(request);
        return { statusCode: 200 };
      }),
  });
}

async function setupZasp() {
  const zasp = await import("./dist/index.js");
  zasp.protect();
  return zasp;
}

let zasp;
if (${JSON.stringify(loadOrder)} === "apm_first") {
  await setupSentry();
  zasp = await setupZasp();
} else {
  zasp = await setupZasp();
  await setupSentry();
}

const express = req("express");
zasp.hookExpressModule(express);
const Database = req("better-sqlite3");
zasp.hookBetterSqlite3Module(Database);

const db = new Database(":memory:");
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users (name) VALUES ('alice');");

const app = express();
app.get("/users/search", (reqObj, res) => {
  const name = String(reqObj.query.name ?? "");
  const rows = db.prepare(\`SELECT id, name FROM users WHERE name = '\${name}'\`).all();
  res.json({ rows: rows.map((r) => r.name) });
});
app.get("/boom", () => {
  throw new Error("expected app error for sentry");
});
Sentry.setupExpressErrorHandler(app);
app.use((err, _req, res, _next) => {
  if (!res.headersSent) {
    res.status(500).json({ error: err.message });
  }
});

const server = await new Promise((resolve) => {
  const s = app.listen(0, "127.0.0.1", () => resolve(s));
});
const port = server.address().port;

const call = (p) =>
  new Promise((resolve, reject) => {
    http.get(\`http://127.0.0.1:\${port}\${p}\`, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode, body }));
    }).on("error", reject);
  });

const ok = await call("/users/search?name=alice");
const atk = await call("/users/search?name=" + encodeURIComponent("' OR '1'='1"));
const errRes = await call("/boom");

zasp.setFaultInjector(() => {
  throw new Error("simulated core failure");
});
let failOpen;
try {
  failOpen = await call("/users/search?name=alice");
} finally {
  zasp.setFaultInjector(undefined);
}

await Sentry.close(1000);
server.closeAllConnections?.();
await new Promise((r) => server.close(() => r()));

console.log(JSON.stringify({
  okStatus: ok.status,
  okBody: JSON.parse(ok.body),
  atkStatus: atk.status,
  errStatus: errRes.status,
  failOpenStatus: failOpen.status,
  sentryEventCount: captured.length,
}));
`;
}

test("Node OpenTelemetry loaded BEFORE zasp-firewall coexists cleanly", () => {
  const res = runNodeProbe(otelProbeScript("apm_first"));
  assert.equal(res.okStatus, 200);
  assert.deepEqual(res.okBody, { rows: ["alice"] });
  assert.equal(res.atkStatus, 403);
  assert.ok(res.spanCount >= 2, `Expected >= 2 OpenTelemetry spans, got ${res.spanCount}`);
});

test("Node zasp-firewall loaded BEFORE OpenTelemetry coexists cleanly", () => {
  const res = runNodeProbe(otelProbeScript("zasp_first"));
  assert.equal(res.okStatus, 200);
  assert.deepEqual(res.okBody, { rows: ["alice"] });
  assert.equal(res.atkStatus, 403);
  assert.ok(res.spanCount >= 2, `Expected >= 2 OpenTelemetry spans, got ${res.spanCount}`);
});

test("Node Sentry loaded BEFORE zasp-firewall coexists cleanly", () => {
  const res = runNodeProbe(sentryProbeScript("apm_first"));
  assert.equal(res.okStatus, 200);
  assert.deepEqual(res.okBody, { rows: ["alice"] });
  assert.equal(res.atkStatus, 403);
  assert.equal(res.errStatus, 500);
  assert.equal(res.failOpenStatus, 200);
  assert.ok(res.sentryEventCount >= 1, `Expected Sentry to capture /boom error`);
});

test("Node zasp-firewall loaded BEFORE Sentry coexists cleanly", () => {
  const res = runNodeProbe(sentryProbeScript("zasp_first"));
  assert.equal(res.okStatus, 200);
  assert.deepEqual(res.okBody, { rows: ["alice"] });
  assert.equal(res.atkStatus, 403);
  assert.equal(res.errStatus, 500);
  assert.equal(res.failOpenStatus, 200);
  assert.ok(res.sentryEventCount >= 1, `Expected Sentry to capture /boom error`);
});
