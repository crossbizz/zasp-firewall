import assert from "node:assert/strict";
import test from "node:test";
import Database from "better-sqlite3";
import Fastify from "fastify";
import {
  onBlock,
  protect,
  setFaultInjector,
} from "../dist/index.js";

test("Fastify auto-hook blocks SQLi attacks with 403 and never leaks rule_id", async () => {
  protect();
  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
  db.prepare("INSERT INTO users (name) VALUES (?)").run("Alice");
  db.prepare("INSERT INTO users (name) VALUES (?)").run("O'Brien");

  const app = Fastify();
  app.get("/users/search", async (request) => {
    const name = String(request.query?.name ?? "");
    const rows = db
      .prepare(`SELECT name FROM users WHERE name = '${name}'`)
      .all();
    return { users: rows };
  });
  app.post("/orders/search", async (request) => {
    const name = String(request.body?.filters?.name ?? "");
    const rows = db
      .prepare(`SELECT name FROM users WHERE name = '${name}'`)
      .all();
    return { users: rows };
  });

  try {
    // 1. Query string SQLi -> 403 without leaking rule_id
    const resQuery = await app.inject({
      method: "GET",
      url: "/users/search?name=%27%20OR%20%271%27%3D%271",
    });
    assert.equal(resQuery.statusCode, 403);
    const bodyQuery = resQuery.json();
    assert.equal(bodyQuery.error, "request_blocked");
    assert.ok(typeof bodyQuery.request_id === "string" && bodyQuery.request_id.length > 0);
    assert.equal("rule_id" in bodyQuery, false);
    assert.equal(resQuery.body.includes("sql_injection"), false);

    // 2. JSON POST body SQLi -> 403 without leaking rule_id
    const resBody = await app.inject({
      method: "POST",
      url: "/orders/search",
      payload: { filters: { name: "' OR 1=1 --" } },
    });
    assert.equal(resBody.statusCode, 403);
    assert.equal(resBody.json().error, "request_blocked");
    assert.equal(resBody.body.includes("sql_injection"), false);

    // 3. Custom onBlock handler works cleanly
    onBlock(({ requestId }) => ({
      status: 451,
      body: { custom_blocked: true, ref: requestId },
    }));
    try {
      const resCustom = await app.inject({
        method: "GET",
        url: "/users/search?name=%27%20OR%20%271%27%3D%271",
      });
      assert.equal(resCustom.statusCode, 451);
      assert.equal(resCustom.json().custom_blocked, true);
    } finally {
      onBlock(undefined);
    }
  } finally {
    await app.close();
    db.close();
  }
});

test("Fastify middleware allows benign requests and fails open on injected fault", async () => {
  protect();
  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
  db.prepare("INSERT INTO users (name) VALUES (?)").run("Alice");
  db.prepare("INSERT INTO users (name) VALUES (?)").run("O'Brien");

  const app = Fastify();
  app.get("/users/safe", async (request) => {
    const name = String(request.query?.name ?? "");
    const rows = db.prepare("SELECT name FROM users WHERE name = ?").all(name);
    return { users: rows };
  });
  app.get("/users/raw", async (request) => {
    const name = String(request.query?.name ?? "");
    const rows = db
      .prepare(`SELECT name FROM users WHERE name = '${name}'`)
      .all();
    return { users: rows };
  });

  try {
    // 1. Benign parameterized query including apostrophe succeeds with 200
    const resOk = await app.inject({
      method: "GET",
      url: "/users/safe?name=O%27Brien",
    });
    assert.equal(resOk.statusCode, 200);
    assert.deepEqual(resOk.json(), { users: [{ name: "O'Brien" }] });

    // 2. Fault injection fails open -> 200
    setFaultInjector(() => {
      throw new Error("fastify detector fault");
    });
    try {
      const resFault = await app.inject({
        method: "GET",
        url: "/users/raw?name=%27%20OR%20%271%27%3D%271",
      });
      assert.equal(resFault.statusCode, 200);
      assert.equal(resFault.json().users.length, 2);
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    await app.close();
    db.close();
  }
});
