import assert from "node:assert/strict";
import test from "node:test";
import Database from "better-sqlite3";
import express from "express";

import { protect, setFaultInjector } from "../dist/index.js";
import { getRuntime } from "../dist/runtime.js";

function startExpressApp() {
  protect();
  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
  db.prepare("INSERT INTO users (name) VALUES (?)").run("alice");

  const app = express();
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });
  app.get("/users", (req, res) => {
    const name = String(req.query.name ?? "");
    const rows = db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all();
    res.json({ rows });
  });

  return new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            server.closeAllConnections?.();
            server.close(() => {
              db.close();
              res();
            });
          }),
      });
    });
  });
}

test("Node attack wave defaults to monitor, emits exactly 1 event for 15 attacks, and keeps benign traffic 200", async () => {
  const srv = await startExpressApp();
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.drainEventBatch(1000);

  try {
    for (let i = 0; i < 15; i += 1) {
      const resp = await fetch(
        `${srv.baseUrl}/users?name=${encodeURIComponent("' OR '1'='1")}`,
      );
      assert.equal(resp.status, 403);
    }

    // Default mode is monitor -> subsequent benign request still returns 200!
    const benign = await fetch(`${srv.baseUrl}/health`);
    assert.equal(benign.status, 200);
    assert.deepEqual(await benign.json(), { status: "ok" });

    const batch = rt.drainEventBatch(100);
    const sqli = batch.events.filter((e) => e.rule_id === "sql_injection");
    const waves = batch.events.filter((e) => e.rule_id === "ingress.attack_wave");
    assert.equal(sqli.length, 15);
    assert.equal(waves.length, 1, `expected 1 correlated wave event, got ${waves.length}`);
    assert.equal(waves[0].action, "monitor");
    assert.equal(waves[0].category, "ingress");
    assert.equal(waves[0].wave.detections, 5);
    assert.ok(waves[0].wave.rules.includes("sql_injection"));
  } finally {
    await srv.close();
    rt.reloadEnvConfig();
    rt.drainEventBatch(1000);
  }
});

test("Node attack wave opt-in block mode blocks during cooldown, resets after cooldown, and fails open", async () => {
  const srv = await startExpressApp();
  const rt = getRuntime();
  try {
    rt.applyPolicyToml(
      `
[firewall]
mode = "block"

[attack_wave]
enabled = true
mode = "block"
threshold = 4
window_secs = 60
cooldown_secs = 1
`,
      "test:node_attack_wave_block",
    );
    rt.drainEventBatch(1000);
    for (let i = 0; i < 6; i += 1) {
      const resp = await fetch(
        `${srv.baseUrl}/users?name=${encodeURIComponent("' OR '1'='1")}`,
      );
      assert.equal(resp.status, 403);
    }

    // Active wave blocks subsequent benign request with 403 (never leaking rule_id).
    const blocked = await fetch(`${srv.baseUrl}/health`);
    assert.equal(blocked.status, 403);
    const body = await blocked.json();
    assert.equal(body.error, "request_blocked");
    assert.ok(!JSON.stringify(body).includes("attack_wave"));

    // Fault injection on ingress fails open -> 200 OK.
    setFaultInjector(() => {
      throw new Error("injected node attack wave fault");
    });
    try {
      const failOpen = await fetch(`${srv.baseUrl}/health`);
      assert.equal(failOpen.status, 200);
    } finally {
      setFaultInjector(undefined);
    }

    // Exactly 1 correlated wave event for wave 1.
    const wave1 = rt
      .drainEventBatch(100)
      .events.filter((e) => e.rule_id === "ingress.attack_wave");
    assert.equal(wave1.length, 1);
    assert.equal(wave1[0].action, "block");

    // Advance past 1-second cooldown -> benign allowed again, new burst triggers wave #2.
    await new Promise((r) => setTimeout(r, 1150));
    const recovered = await fetch(`${srv.baseUrl}/health`);
    assert.equal(recovered.status, 200);

    for (let i = 0; i < 4; i += 1) {
      const resp = await fetch(
        `${srv.baseUrl}/users?name=${encodeURIComponent("' OR '1'='1")}`,
      );
      assert.equal(resp.status, 403);
    }
    const wave2 = rt
      .drainEventBatch(100)
      .events.filter((e) => e.rule_id === "ingress.attack_wave");
    assert.equal(wave2.length, 1);
  } finally {
    setFaultInjector(undefined);
    await srv.close();
    rt.resetCircuitBreaker();
    rt.reloadEnvConfig();
    rt.drainEventBatch(1000);
  }
});
