import assert from "node:assert/strict";
import test from "node:test";
import Database from "better-sqlite3";
import mysql2 from "mysql2";
import mysql2Promise from "mysql2/promise";
import {
  FirewallBlockedError,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

test("mysql2 blocks MySQL SQLi on Connection and PromiseConnection before network", async () => {
  protect();
  let callbackDriverHit = false;
  const fakeConn = Object.create(mysql2.Connection.prototype);
  fakeConn.addCommand = () => {
    callbackDriverHit = true;
    return {};
  };

  await new Promise((resolve, reject) => {
    runWithContext(
      {
        requestId: "req_mysql2_cb_atk",
        method: "GET",
        route: "/users",
        inputs: [{ source: "query", path: "name", value: "' OR 1=1 #" }],
      },
      () => {
        fakeConn.query(
          "SELECT * FROM users WHERE name = '' OR 1=1 #'",
          (err) => {
            try {
              assert.ok(err instanceof FirewallBlockedError);
              assert.equal(err.ruleId, "sql_injection");
              assert.equal(err.requestId, "req_mysql2_cb_atk");
              resolve();
            } catch (e) {
              reject(e);
            }
          },
        );
      },
    );
  });
  assert.equal(callbackDriverHit, false);

  let promiseDriverHit = false;
  const fakePromiseConn = Object.create(
    mysql2Promise.PromiseConnection.prototype,
  );
  fakePromiseConn.Promise = Promise;
  fakePromiseConn.connection = {
    config: { trace: false },
    query: (_sql, _vals, cb) => {
      promiseDriverHit = true;
      const callback = typeof _vals === "function" ? _vals : cb;
      callback?.(null, [{ id: 1 }]);
    },
    execute: (_sql, _vals, cb) => {
      promiseDriverHit = true;
      const callback = typeof _vals === "function" ? _vals : cb;
      callback?.(null, [{ id: 1 }]);
    },
  };

  await assert.rejects(
    async () => {
      await runWithContext(
        {
          requestId: "req_mysql2_p_atk",
          method: "POST",
          route: "/orders",
          inputs: [
            { source: "body", path: "id", value: "1 UNION SELECT 1,version()#" },
          ],
        },
        async () => {
          await fakePromiseConn.execute(
            "SELECT id, total FROM orders WHERE id = 1 UNION SELECT 1,version()#",
          );
        },
      );
    },
    (err) =>
      err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
  );
  assert.equal(promiseDriverHit, false);
});

test("mysql2 allows benign MySQL queries and fails open on injected error", async () => {
  protect();
  const executed = [];
  const fakePromiseConn = Object.create(
    mysql2Promise.PromiseConnection.prototype,
  );
  fakePromiseConn.Promise = Promise;
  fakePromiseConn.connection = {
    config: { trace: false },
    query: (sql, vals, cb) => {
      const callback = typeof vals === "function" ? vals : cb;
      executed.push({ sql, vals: typeof vals === "function" ? undefined : vals });
      callback?.(null, [{ id: 1, name: "O'Brien" }], []);
    },
    execute: (sql, vals, cb) => {
      const callback = typeof vals === "function" ? vals : cb;
      executed.push({ sql, vals: typeof vals === "function" ? undefined : vals });
      callback?.(null, [{ id: 1, name: "O'Brien" }], []);
    },
  };

  // Benign parameterized and escaped queries succeed
  const rows = await runWithContext(
    {
      requestId: "req_mysql2_ok",
      method: "GET",
      route: "/users",
      inputs: [{ source: "query", path: "name", value: "O'Brien" }],
    },
    async () => {
      const r1 = await fakePromiseConn.query(
        "SELECT * FROM users WHERE name = ?",
        ["O'Brien"],
      );
      const r2 = await fakePromiseConn.execute(
        "SELECT * FROM users WHERE name = 'O\\'Brien'",
      );
      return [r1, r2];
    },
  );
  assert.equal(rows.length, 2);
  assert.equal(executed.length, 2);

  // Fault injection fails open
  setFaultInjector(() => {
    throw new Error("mysql2 detector fault");
  });
  try {
    await runWithContext(
      {
        requestId: "req_mysql2_fault",
        method: "GET",
        route: "/users",
        inputs: [{ source: "query", path: "name", value: "' OR 1=1 #" }],
      },
      async () => {
        await fakePromiseConn.query(
          "SELECT * FROM users WHERE name = '' OR 1=1 #'",
        );
      },
    );
  } finally {
    setFaultInjector(undefined);
  }
  assert.equal(executed.length, 3);
});

test("better-sqlite3 blocks SQLi attack before executing against in-memory DB", () => {
  protect();
  const db = new Database(":memory:");
  try {
    db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
    db.prepare("INSERT INTO users (name) VALUES (?)").run("Alice");
    db.prepare("INSERT INTO users (name) VALUES (?)").run("O'Brien");

    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_bsqlite_atk",
            method: "GET",
            route: "/users",
            inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
          },
          () => {
            db.prepare(
              "SELECT name FROM users WHERE name = '' OR '1'='1'",
            ).all();
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError &&
        err.ruleId === "sql_injection" &&
        err.requestId === "req_bsqlite_atk",
    );

    // Also blocks db.exec with user-controlled SQLi
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_bsqlite_exec_atk",
            method: "POST",
            route: "/admin",
            inputs: [
              { source: "body", path: "name", value: "x'); DROP TABLE users; --" },
            ],
          },
          () => {
            db.exec("INSERT INTO users (name) VALUES ('x'); DROP TABLE users; --')");
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
    );

    // Users table must still exist intact!
    const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM users").get();
    assert.equal(countRow.cnt, 2);
  } finally {
    db.close();
  }
});

test("better-sqlite3 allows benign parameterized/escaped queries and fails open on fault", () => {
  protect();
  const db = new Database(":memory:");
  try {
    db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
    db.prepare("INSERT INTO users (name) VALUES (?)").run("O'Brien");
    db.prepare("INSERT INTO users (name) VALUES (?)").run("Bob");

    const rows = runWithContext(
      {
        requestId: "req_bsqlite_ok",
        method: "GET",
        route: "/users",
        inputs: [
          { source: "query", path: "name", value: "O'Brien" },
          { source: "query", path: "bad", value: "' OR 1=1 --" },
        ],
      },
      () => {
        const r1 = db.prepare("SELECT name FROM users WHERE name = ?").all("O'Brien");
        const r2 = db
          .prepare("SELECT name FROM users WHERE name = 'O''Brien'")
          .all();
        const r3 = db
          .prepare("SELECT name FROM users WHERE name = ?")
          .all("' OR 1=1 --");
        return { r1, r2, r3 };
      },
    );
    assert.equal(rows.r1.length, 1);
    assert.equal(rows.r2.length, 1);
    assert.equal(rows.r3.length, 0);

    // Fault injection fails open
    setFaultInjector(() => {
      throw new Error("better-sqlite3 fault");
    });
    try {
      const faultRows = runWithContext(
        {
          requestId: "req_bsqlite_fault",
          method: "GET",
          route: "/users",
          inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
        },
        () =>
          db.prepare("SELECT name FROM users WHERE name = '' OR '1'='1'").all(),
      );
      assert.equal(faultRows.length, 2);
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    db.close();
  }
});
