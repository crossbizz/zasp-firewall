import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";
import {
  FirewallBlockedError,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

test("pg Client.prototype.query blocks SQL injection before touching network", async () => {
  protect();
  const client = new pg.Client();
  let underlyingCalled = false;
  // Stub submit so benign queries succeed without a live Postgres socket.
  client.submit = () => {
    underlyingCalled = true;
  };

  await assert.rejects(
    async () => {
      await runWithContext(
        {
          requestId: "req_pg_node_atk",
          method: "POST",
          route: "/docs/search",
          inputs: [{ source: "body", path: "tag", value: "$$ OR 1=1; --" }],
        },
        async () => {
          await client.query("SELECT * FROM docs WHERE tag = $$$$ OR 1=1; --$$");
        },
      );
    },
    (err) => {
      assert.ok(err instanceof FirewallBlockedError);
      assert.equal(err.ruleId, "sql_injection");
      assert.equal(err.requestId, "req_pg_node_atk");
      return true;
    },
  );
  assert.equal(underlyingCalled, false);
});

test("pg Pool.prototype.query blocks query-object SQLi, allows benign, and fails open on fault", async () => {
  protect();
  const executed = [];
  const pool = new pg.Pool();
  pool.connect = (cb) => {
    const fakeClient = {
      once: () => {},
      removeListener: () => {},
      release: () => {},
      query: (q, v, qcb) => {
        const callback = typeof v === "function" ? v : qcb;
        const values = typeof v === "function" ? undefined : v;
        executed.push({ q, v: values });
        callback?.(null, { rows: [{ ok: true }] });
      },
    };
    if (typeof cb === "function") {
      queueMicrotask(() => cb(null, fakeClient, fakeClient.release));
      return undefined;
    }
    return Promise.resolve(fakeClient);
  };

  // 1. Query config object attack blocked before pool.connect is called.
  await assert.rejects(
    async () => {
      await runWithContext(
        {
          requestId: "req_pool_atk",
          method: "GET",
          route: "/users",
          inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
        },
        async () => {
          await pool.query({
            text: "SELECT * FROM users WHERE name = '' OR '1'='1'",
          });
        },
      );
    },
    (err) => err instanceof FirewallBlockedError && err.ruleId === "sql_injection",
  );
  assert.equal(executed.length, 0);

  // 2. Benign parameterized and escaped queries pass through to pool.
  const resParam = await runWithContext(
    {
      requestId: "req_pool_ok",
      method: "GET",
      route: "/users",
      inputs: [
        { source: "query", path: "name", value: "' OR 1=1 --" },
        { source: "query", path: "surname", value: "O'Brien" },
      ],
    },
    async () => {
      const r1 = await pool.query("SELECT * FROM users WHERE name = $1", [
        "' OR 1=1 --",
      ]);
      const r2 = await pool.query(
        "SELECT * FROM users WHERE surname = 'O''Brien'",
      );
      return [r1, r2];
    },
  );
  assert.equal(resParam.length, 2);
  assert.equal(executed.length, 2);

  // 3. Fault injection inside detector fails open and lets query run.
  setFaultInjector(() => {
    throw new Error("injected wasm fault");
  });
  try {
    await runWithContext(
      {
        requestId: "req_pool_fault",
        method: "GET",
        route: "/users",
        inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
      },
      async () => {
        await pool.query("SELECT * FROM users WHERE name = '' OR '1'='1'");
      },
    );
  } finally {
    setFaultInjector(undefined);
  }
  assert.equal(executed.length, 3);
  await pool.end();
});
