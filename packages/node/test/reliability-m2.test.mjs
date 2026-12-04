import assert from "node:assert/strict";
import childProcess from "node:child_process";
import test from "node:test";
import pg from "pg";
import {
  FirewallBlockedError,
  HOOK_COMPATIBILITY_TABLE,
  HookCircuitBreaker,
  checkHookCompatibility,
  getRuntime,
  hookMysql2Module,
  hookPgModule,
  parseSemver,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

function resetRuntimeState() {
  const runtime = getRuntime();
  setFaultInjector(undefined);
  runtime.setKillSwitch(false);
  runtime.resetCircuitBreaker();
  runtime.setCheckDeadlineMs(5);
  delete process.env.ZASP_FIREWALL_MODE;
  runtime.reloadEnvConfig();
}

function busyWaitMs(ms) {
  const end = process.hrtime.bigint() + BigInt(Math.round(ms * 1_000_000));
  while (process.hrtime.bigint() < end) {
    // deterministic synchronous CPU delay for deadline test
  }
}

test("check deadline exceeded fails open and increments checksTimedOut", async () => {
  protect();
  resetRuntimeState();
  const runtime = getRuntime();
  const before = runtime.checksTimedOut;
  runtime.setCheckDeadlineMs(2);

  const executed = [];
  const pool = new pg.Pool();
  pool.connect = (cb) => {
    const fakeClient = {
      once: () => {},
      removeListener: () => {},
      release: () => {},
      query: (q, v, qcb) => {
        const callback = typeof v === "function" ? v : qcb;
        executed.push(q);
        callback?.(null, { rows: [{ ok: true }] });
      },
    };
    if (typeof cb === "function") {
      queueMicrotask(() => cb(null, fakeClient, fakeClient.release));
      return undefined;
    }
    return Promise.resolve(fakeClient);
  };

  setFaultInjector(() => {
    busyWaitMs(10);
  });
  try {
    await runWithContext(
      {
        requestId: "req_node_deadline",
        method: "GET",
        route: "/slow",
        inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
      },
      async () => {
        await pool.query("SELECT * FROM users WHERE name = '' OR '1'='1'");
      },
    );
    assert.equal(executed.length, 1);
    assert.equal(runtime.checksTimedOut, before + 1);
  } finally {
    resetRuntimeState();
    await pool.end();
  }
});

test("per-hook circuit breaker disables failing hook while keeping other hooks active", async () => {
  protect();
  resetRuntimeState();
  const runtime = getRuntime();

  const executed = [];
  const pool = new pg.Pool();
  pool.connect = (cb) => {
    const fakeClient = {
      once: () => {},
      removeListener: () => {},
      release: () => {},
      query: (q, v, qcb) => {
        const callback = typeof v === "function" ? v : qcb;
        executed.push(q);
        callback?.(null, { rows: [{ ok: true }] });
      },
    };
    if (typeof cb === "function") {
      queueMicrotask(() => cb(null, fakeClient, fakeClient.release));
      return undefined;
    }
    return Promise.resolve(fakeClient);
  };

  setFaultInjector(() => {
    throw new Error("injected pg error");
  });
  try {
    for (let i = 0; i < 5; i += 1) {
      await runWithContext(
        {
          requestId: `req_node_cb_${i}`,
          method: "GET",
          route: "/cb",
          inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
        },
        async () => {
          await pool.query("SELECT * FROM users WHERE name = '' OR '1'='1'");
        },
      );
    }
    assert.equal(executed.length, 5);
  } finally {
    setFaultInjector(undefined);
  }

  try {
    assert.equal(runtime.isHookDisabled("pg"), true);
    const statuses = Object.fromEntries(
      runtime.getHookStatuses().map((h) => [h.package, h]),
    );
    assert.equal(statuses.pg.state, "disabled_errors");

    // pg remains bypassed even after injector is cleared
    await runWithContext(
      {
        requestId: "req_node_cb_after",
        method: "GET",
        route: "/cb",
        inputs: [{ source: "query", path: "name", value: "' OR '1'='1" }],
      },
      async () => {
        await pool.query("SELECT * FROM users WHERE name = '' OR '1'='1'");
      },
    );
    assert.equal(executed.length, 6);

    // Meanwhile child_process remains active and still blocks!
    assert.equal(runtime.isHookDisabled("child_process"), false);
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_node_cb_shell",
            method: "POST",
            route: "/run",
            inputs: [{ source: "body", path: "cmd", value: "&& id" }],
          },
          () => {
            childProcess.execSync("echo hi && id");
          },
        );
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "shell_injection",
    );
  } finally {
    resetRuntimeState();
    await pool.end();
  }
});

test("HookCircuitBreaker respects threshold, rolling window, and cooldown", () => {
  const cb = new HookCircuitBreaker({
    failureThreshold: 3,
    windowMs: 60_000,
    cooldownMs: 10_000,
  });
  assert.equal(cb.isOpen("pg", 100_000), false);
  assert.equal(cb.recordFailure("pg", 100_000), false);
  assert.equal(cb.recordFailure("pg", 101_000), false);
  assert.equal(cb.recordFailure("pg", 102_000), true);
  assert.equal(cb.isOpen("pg", 105_000), true);
  assert.deepEqual(cb.disabledHooks(105_000), ["pg"]);
  assert.equal(cb.isOpen("pg", 113_000), false);
});

test("kill switch via live config swap and env var bypasses and restores blocking", async () => {
  protect();
  resetRuntimeState();
  const runtime = getRuntime();

  try {
    // Baseline blocks
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_ks_base",
            method: "POST",
            route: "/run",
            inputs: [{ source: "body", path: "cmd", value: "&& id" }],
          },
          () => {
            childProcess.execSync("echo hi && id");
          },
        );
      },
      (err) => err instanceof FirewallBlockedError,
    );

    // 1. Live config swap with kill_switch: true
    const v1 = runtime.swapConfigJson(
      JSON.stringify({
        schema: "zasp.firewall.config/v1",
        version: 40,
        enabled: true,
        kill_switch: true,
        default_mode: "block",
        rules: { shell_injection: { mode: "block" } },
      }),
    );
    assert.equal(v1, 40);
    assert.equal(runtime.isKillSwitched(), true);

    runWithContext(
      {
        requestId: "req_ks_off",
        method: "POST",
        route: "/run",
        inputs: [{ source: "body", path: "cmd", value: "&& echo done" }],
      },
      () => {
        const out = childProcess.execSync("echo ok && echo done", { encoding: "utf8" });
        assert.ok(out.includes("ok") && out.includes("done"));
      },
    );

    // 2. Malformed config rejected without breaking active state
    assert.throws(() => runtime.swapConfigJson("{invalid"));
    assert.equal(runtime.isKillSwitched(), true);

    // 3. Re-enable via live config swap
    const v2 = runtime.swapConfigJson(
      JSON.stringify({
        schema: "zasp.firewall.config/v1",
        version: 41,
        enabled: true,
        kill_switch: false,
        default_mode: "block",
        rules: { shell_injection: { mode: "block" } },
      }),
    );
    assert.equal(v2, 41);
    assert.equal(runtime.isKillSwitched(), false);

    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_ks_on",
            method: "POST",
            route: "/run",
            inputs: [{ source: "body", path: "cmd", value: "&& id" }],
          },
          () => {
            childProcess.execSync("echo hi && id");
          },
        );
      },
      (err) => err instanceof FirewallBlockedError,
    );

    // 4. Env ZASP_FIREWALL_MODE=off also enables kill switch
    process.env.ZASP_FIREWALL_MODE = "off";
    runtime.reloadEnvConfig();
    assert.equal(runtime.isKillSwitched(), true);
  } finally {
    resetRuntimeState();
  }
});

test("unsupported driver version leaves module completely unhooked and reports status", () => {
  protect();
  resetRuntimeState();
  const runtime = getRuntime();

  assert.ok("pg" in HOOK_COMPATIBILITY_TABLE);
  assert.deepEqual(parseSemver("8.23.1"), [8, 23, 1]);

  function origPgQuery() {
    return "raw-pg";
  }
  const fakePg = {
    version: "99.0.0",
    Client: { prototype: { query: origPgQuery } },
    Pool: { prototype: { query: origPgQuery } },
  };
  hookPgModule(fakePg, { versionOverride: "99.0.0" });

  // Prototype methods must be completely untouched!
  assert.equal(fakePg.Client.prototype.query, origPgQuery);
  assert.equal(fakePg.Pool.prototype.query, origPgQuery);

  const statuses = Object.fromEntries(
    runtime.getHookStatuses().map((h) => [h.package, h]),
  );
  assert.equal(statuses.pg.state, "unsupported_version");
  assert.equal(statuses.pg.version, "99.0.0");

  // Also test mysql2 with unsupported old version 1.0.0
  function origMysqlQuery() {
    return "raw-mysql";
  }
  const fakeMysql2 = {
    Connection: { prototype: { query: origMysqlQuery, execute: origMysqlQuery } },
  };
  hookMysql2Module(fakeMysql2, { versionOverride: "1.0.0" });
  assert.equal(fakeMysql2.Connection.prototype.query, origMysqlQuery);

  const statuses2 = Object.fromEntries(
    runtime.getHookStatuses().map((h) => [h.package, h]),
  );
  assert.equal(statuses2.mysql2.state, "unsupported_version");
  assert.equal(statuses2.mysql2.version, "1.0.0");

  const supported = checkHookCompatibility("pg", { versionOverride: "8.23.1" });
  assert.equal(supported.supported, true);
  assert.equal(supported.version, "8.23.1");

  resetRuntimeState();
});
