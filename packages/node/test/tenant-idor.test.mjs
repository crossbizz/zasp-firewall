import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import Database from "better-sqlite3";
import express from "express";
import { protect, setTenant } from "../dist/index.js";
import { setFaultInjector } from "../dist/fail-open.js";
import { getRuntime } from "../dist/runtime.js";

function createTestServer() {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, total INTEGER)");
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, order_id INTEGER, tenant_id TEXT)");
  db.exec("INSERT INTO orders (id, tenant_id, total) VALUES (1, 'tenant_a', 100)");
  db.exec("INSERT INTO orders (id, tenant_id, total) VALUES (2, 'tenant_b', 200)");
  db.exec("INSERT INTO items (id, order_id, tenant_id) VALUES (10, 1, 'tenant_a')");
  db.exec("INSERT INTO items (id, order_id, tenant_id) VALUES (20, 2, 'tenant_b')");

  const app = express();

  app.get("/orders/unsafe", (req, res) => {
    setTenant("tenant_a");
    const id = Number(req.query.id ?? 2);
    const rows = db.prepare(`SELECT id, total FROM orders WHERE id = ${id}`).all();
    res.json({ rows });
  });

  app.get("/orders/safe", (req, res) => {
    setTenant("tenant_a");
    const id = Number(req.query.id ?? 1);
    const rows = db
      .prepare("SELECT id, total FROM orders WHERE id = ? AND tenant_id = ?")
      .all(id, "tenant_a");
    res.json({ rows });
  });

  app.get("/orders/cross-param", (req, res) => {
    setTenant("tenant_a");
    const id = Number(req.query.id ?? 2);
    const rows = db
      .prepare("SELECT id, total FROM orders WHERE id = ? AND tenant_id = ?")
      .all(id, "tenant_b");
    res.json({ rows });
  });

  app.get("/orders/join-unsafe", (_req, res) => {
    setTenant("tenant_a");
    const rows = db
      .prepare(
        "SELECT o.id, i.id AS item_id FROM orders o JOIN items i ON o.id = i.order_id WHERE o.tenant_id = 'tenant_a'",
      )
      .all();
    res.json({ rows });
  });

  app.post("/orders/insert-cross", (_req, res) => {
    setTenant("tenant_a");
    db.prepare("INSERT INTO orders (id, tenant_id, total) VALUES (?, ?, ?)").run(
      99,
      "tenant_b",
      50,
    );
    res.json({ ok: true });
  });

  app.get("/orders/unparseable", (_req, res) => {
    setTenant("tenant_a");
    try {
      db.exec("SELECT * FROM orders VENDOR_EXT %%% INVALID(((");
      res.json({ sqliteError: false });
    } catch {
      res.json({ sqliteError: true });
    }
  });

  const server = http.createServer(app);
  return { server, db };
}

test("Node tenant IDOR defaults to monitor first and enforces block mode across joins, params, inserts, and unparseable SQL", async () => {
  protect();
  const rt = getRuntime();
  rt.reloadEnvConfig();

  const { server, db } = createTestServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Default mode is monitor first.
    rt.applyPolicyToml(`
[firewall]
mode = "block"

[tenant_idor]
protected_tables = [
  { table = "orders", tenant_column = "tenant_id" },
  { table = "items", tenant_column = "tenant_id" },
]
`);
    rt.drainEventBatch(1000);

    const monRes = await fetch(`${base}/orders/unsafe?id=2`);
    assert.equal(monRes.status, 200);
    const monEvents = rt
      .drainEventBatch(100)
      .events.filter((e) => e.rule_id === "tenant_idor");
    assert.equal(monEvents.length, 1);
    assert.equal(monEvents[0].action, "monitor");

    // 2. Opt-in block mode enforces SELECT, params, JOIN, INSERT and allows scoped + unparseable.
    rt.applyPolicyToml(`
[tenant_idor]
mode = "block"
protected_tables = [
  { table = "orders", tenant_column = "tenant_id" },
  { table = "items", tenant_column = "tenant_id" },
]
`);
    rt.drainEventBatch(1000);

    const safeRes = await fetch(`${base}/orders/safe?id=1`);
    assert.equal(safeRes.status, 200);
    const safeJson = await safeRes.json();
    assert.equal(safeJson.rows.length, 1);
    assert.equal(safeJson.rows[0].id, 1);

    for (const [method, url] of [
      ["GET", `${base}/orders/unsafe?id=2`],
      ["GET", `${base}/orders/cross-param?id=2`],
      ["GET", `${base}/orders/join-unsafe`],
      ["POST", `${base}/orders/insert-cross`],
    ]) {
      const r = await fetch(url, { method });
      assert.equal(r.status, 403, `expected 403 on ${method} ${url}`);
      const txt = await r.text();
      assert.ok(!txt.includes("tenant_idor"));
    }

    const beforeCount = rt.engine.unparseableSqlCount();
    const unpRes = await fetch(`${base}/orders/unparseable`);
    assert.equal(unpRes.status, 200);
    const unpBody = await unpRes.json();
    assert.equal(unpBody.sqliteError, true);
    assert.equal(rt.engine.unparseableSqlCount(), beforeCount + 1);

    // 3. Fail-open under fault injection.
    setFaultInjector(() => {
      throw new Error("injected tenant_idor fault");
    });
    try {
      const fo = await fetch(`${base}/orders/unsafe?id=2`);
      assert.equal(fo.status, 200);
    } finally {
      setFaultInjector(undefined);
      rt.resetCircuitBreaker();
    }
  } finally {
    rt.reloadEnvConfig();
    db.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
