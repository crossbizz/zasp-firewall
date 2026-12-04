import childProcess from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "../../packages/node/node_modules/express/index.js";
import pg from "../../packages/node/node_modules/pg/lib/index.js";
import {
  FirewallBlockedError,
  getRuntime,
  hookPgModule,
  protect,
  runWithContext,
  setFaultInjector,
} from "../../packages/node/dist/index.js";

const MOCK_URL = process.env.CHAOS_MOCK_URL ?? "";
const CLOSED_URL = process.env.CHAOS_CLOSED_URL ?? "";
const TOKEN = process.env.CHAOS_TOKEN ?? "zasp_chaos_token";

function busyWaitMs(ms) {
  const end = process.hrtime.bigint() + BigInt(Math.round(ms * 1_000_000));
  while (process.hrtime.bigint() < end) {
    // deterministic synchronous CPU stall
  }
}

async function postMock(endpoint, body) {
  const resp = await fetch(`${MOCK_URL}${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    throw new Error(`mock control ${endpoint} returned ${resp.status}`);
  }
}

async function getMockEventsCount() {
  const resp = await fetch(`${MOCK_URL}/_mock/state`);
  const data = await resp.json();
  return Number(data.events_count ?? 0);
}

function resetRuntime(zaspUrl, zaspToken) {
  const rt = getRuntime();
  setFaultInjector(undefined);
  rt.setKillSwitch(false);
  rt.resetCircuitBreaker();
  rt.setCheckDeadlineMs(5);
  process.env.ZASP_FIREWALL_MODE = "block";
  if (zaspUrl) {
    process.env.ZASP_URL = zaspUrl;
  } else {
    delete process.env.ZASP_URL;
  }
  if (zaspToken) {
    process.env.ZASP_TOKEN = zaspToken;
  } else {
    delete process.env.ZASP_TOKEN;
  }
  rt.reloadEnvConfig();
}

function makePool() {
  const pool = new pg.Pool();
  pool.connect = (cb) => {
    const fakeClient = {
      once: () => {},
      removeListener: () => {},
      release: () => {},
      query: (_sql, vals, qcb) => {
        const callback = typeof vals === "function" ? vals : qcb;
        callback?.(null, { rows: [{ name: "alice" }] });
      },
    };
    if (typeof cb === "function") {
      queueMicrotask(() => cb(null, fakeClient, fakeClient.release));
      return undefined;
    }
    return Promise.resolve(fakeClient);
  };
  return pool;
}

async function runScenario(id, fn) {
  try {
    const details = await fn();
    return {
      id,
      language: "node",
      passed: true,
      app_visible_errors: 0,
      details: String(details ?? "ok"),
    };
  } catch (err) {
    return {
      id,
      language: "node",
      passed: false,
      app_visible_errors: 1,
      details: `${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function main() {
  protect();
  const rt = getRuntime();
  rt.stopReporter();

  const pool = makePool();
  const app = express();
  app.get("/users/search", async (req, res) => {
    const name = String(req.query.name ?? "");
    const result = await pool.query(`SELECT name FROM users WHERE name = '${name}'`);
    res.json({ users: result.rows });
  });
  app.get("/users/safe", async (req, res) => {
    const name = String(req.query.name ?? "");
    const result = await pool.query("SELECT name FROM users WHERE name = $1", [name]);
    res.json({ users: result.rows });
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const scenarios = [];
  try {
    scenarios.push(
      await runScenario("node_detector_panic_all_rules", async () => {
        resetRuntime();
        setFaultInjector(() => {
          throw new Error("injected node detector panic");
        });
        try {
          const rSql = await fetch(
            `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
          );
          if (rSql.status !== 200) {
            throw new Error(`sql panic returned HTTP ${rSql.status}`);
          }

          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-chaos-"));
          const safeFile = path.join(tmpDir, "ok.txt");
          fs.writeFileSync(safeFile, "hello", "utf8");
          try {
            await runWithContext(
              {
                requestId: "req_node_chaos_all",
                method: "GET",
                route: "/chaos",
                inputs: [
                  { source: "query", path: "cmd", value: "; true" },
                  { source: "query", path: "file", value: "../ok.txt" },
                  { source: "query", path: "host", value: "127.0.0.1" },
                ],
              },
              async () => {
                const out = childProcess.execSync("echo ok; true", { encoding: "utf8" });
                if (out.trim() !== "ok") {
                  throw new Error("shell fail-open failed");
                }
                const txt = fs.readFileSync(safeFile, "utf8");
                if (txt !== "hello") {
                  throw new Error("fs fail-open failed");
                }
                const lookedUp = await dns.promises.lookup("127.0.0.1");
                if (!lookedUp.address) {
                  throw new Error("dns fail-open failed");
                }
              },
            );
          } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
          }
        } finally {
          resetRuntime();
        }
        return "all 4 Node detectors failed open with 0 app errors";
      }),
    );

    scenarios.push(
      await runScenario("node_check_deadline_exceeded", async () => {
        resetRuntime();
        rt.setCheckDeadlineMs(2);
        const before = rt.checksTimedOut;
        setFaultInjector(() => busyWaitMs(10));
        try {
          const resp = await fetch(
            `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
          );
          if (resp.status !== 200) {
            throw new Error(`deadline overrun returned HTTP ${resp.status}`);
          }
          if (rt.checksTimedOut <= before) {
            throw new Error("checksTimedOut did not increment");
          }
        } finally {
          resetRuntime();
        }
        return "deadline overrun allowed and counted";
      }),
    );

    scenarios.push(
      await runScenario("node_circuit_breaker_isolation", async () => {
        resetRuntime();
        setFaultInjector(() => {
          throw new Error("node cb boom");
        });
        try {
          for (let i = 0; i < 5; i += 1) {
            const resp = await fetch(
              `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
            );
            if (resp.status !== 200) {
              throw new Error(`breaker fault returned HTTP ${resp.status}`);
            }
          }
        } finally {
          setFaultInjector(undefined);
        }
        try {
          if (!rt.isHookDisabled("pg")) {
            throw new Error("pg circuit breaker did not open");
          }
          const rBypass = await fetch(
            `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
          );
          if (rBypass.status !== 200) {
            throw new Error(`open breaker returned HTTP ${rBypass.status}`);
          }
          let shellBlocked = false;
          try {
            runWithContext(
              {
                requestId: "req_node_cb_other",
                method: "POST",
                route: "/run",
                inputs: [{ source: "body", path: "cmd", value: "; id" }],
              },
              () => {
                childProcess.execSync("echo hi; id");
              },
            );
          } catch (err) {
            if (err instanceof FirewallBlockedError) {
              shellBlocked = true;
            }
          }
          if (!shellBlocked) {
            throw new Error("child_process failed to stay active");
          }
        } finally {
          resetRuntime();
        }
        return "pg isolated by circuit breaker while child_process stayed active";
      }),
    );

    scenarios.push(
      await runScenario("node_kill_switch_live_and_env", async () => {
        resetRuntime();
        rt.swapConfigJson(
          JSON.stringify({
            schema: "zasp.firewall.config/v1",
            version: 90,
            enabled: true,
            kill_switch: true,
            default_mode: "block",
            rules: { sql_injection: { mode: "block" } },
          }),
        );
        const rOff = await fetch(
          `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
        );
        if (rOff.status !== 200) {
          throw new Error(`kill switch returned HTTP ${rOff.status}`);
        }
        resetRuntime();
        const rOn = await fetch(
          `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
        );
        if (rOn.status !== 403) {
          throw new Error(`restored mode returned HTTP ${rOn.status}`);
        }
        return "kill switch bypassed and restored cleanly";
      }),
    );

    scenarios.push(
      await runScenario("node_unsupported_driver_version", async () => {
        resetRuntime();
        function origQuery() {
          return "raw";
        }
        const fakePg = {
          Client: { prototype: { query: origQuery } },
          Pool: { prototype: { query: origQuery } },
        };
        hookPgModule(fakePg, { versionOverride: "99.0.0" });
        if (fakePg.Client.prototype.query !== origQuery) {
          throw new Error("unsupported driver was monkey-patched");
        }
        const st = rt.getHookStatuses().find((h) => h.package === "pg");
        if (!st || st.state !== "unsupported_version") {
          throw new Error("unsupported pg version not reported in hook statuses");
        }
        return "unsupported pg driver left unhooked and reported";
      }),
    );

    scenarios.push(
      await runScenario("node_zasp_server_down", async () => {
        resetRuntime(CLOSED_URL, TOKEN);
        const rOk = await fetch(`${baseUrl}/users/safe?name=alice`);
        const rAtk = await fetch(
          `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
        );
        if (rOk.status !== 200 || rAtk.status !== 403) {
          throw new Error(`unexpected statuses with Zasp down: ${rOk.status}, ${rAtk.status}`);
        }
        await rt.flushReporter();
        resetRuntime();
        return "connection refused handled with 0 app errors";
      }),
    );

    scenarios.push(
      await runScenario("node_zasp_server_slow_hanging", async () => {
        await postMock("/_mock/faults", {
          path: "/api/v1/firewall/events",
          delay_ms: 1500,
          remaining: 2,
        });
        resetRuntime(MOCK_URL, TOKEN);
        process.env.ZASP_FLUSH_INTERVAL_MS = "50";
        rt.startReporter();
        try {
          const t0 = process.hrtime.bigint();
          const r1 = await fetch(
            `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
          );
          const r2 = await fetch(`${baseUrl}/users/safe?name=alice`);
          const elapsedMs = Number(process.hrtime.bigint() - t0) / 1_000_000;
          if (r1.status !== 403 || r2.status !== 200) {
            throw new Error(`unexpected statuses under slow Zasp: ${r1.status}, ${r2.status}`);
          }
          if (elapsedMs > 500) {
            throw new Error(`request latency degraded (${elapsedMs.toFixed(1)}ms)`);
          }
          return `slow Zasp did not stall requests (${elapsedMs.toFixed(1)}ms)`;
        } finally {
          rt.stopReporter();
          await postMock("/_mock/reset", {});
          resetRuntime();
        }
      }),
    );

    scenarios.push(
      await runScenario("node_zasp_server_5xx_429_garbage", async () => {
        await postMock("/_mock/reset", {});
        resetRuntime(MOCK_URL, TOKEN);
        rt.stopReporter();
        const rAtk = await fetch(
          `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
        );
        if (rAtk.status !== 403) {
          throw new Error(`expected 403 got ${rAtk.status}`);
        }
        const faults = [
          { path: "/api/v1/firewall/events", status: 503, remaining: 1 },
          { path: "/api/v1/firewall/events", status: 429, retry_after: 0, remaining: 1 },
          { path: "/api/v1/firewall/events", status: 502, malformed_body: true, remaining: 1 },
        ];
        for (const f of faults) {
          await postMock("/_mock/faults", f);
          await rt.flushReporter();
          const rOk = await fetch(`${baseUrl}/users/safe?name=alice`);
          if (rOk.status !== 200) {
            throw new Error(`fault caused HTTP ${rOk.status}`);
          }
        }
        await postMock("/_mock/reset", {});
        const recovered = await rt.flushReporter();
        if (!recovered || (await getMockEventsCount()) < 1) {
          throw new Error("Node reporter did not recover after 5xx/429/garbage");
        }
        resetRuntime();
        return "survived 503, 429, and garbage responses and recovered";
      }),
    );

    scenarios.push(
      await runScenario("node_invalid_config_swap", async () => {
        resetRuntime();
        const bad = [
          "{not-json",
          JSON.stringify({ schema: "zasp.firewall.config/v99", version: 1, enabled: true }),
          JSON.stringify({
            schema: "zasp.firewall.config/v1",
            version: 2,
            enabled: true,
            event_buffer_capacity: 0,
          }),
        ];
        for (const raw of bad) {
          let threw = false;
          try {
            rt.swapConfigJson(raw);
          } catch {
            threw = true;
          }
          if (!threw) {
            throw new Error(`invalid config accepted: ${raw}`);
          }
        }
        const rAtk = await fetch(
          `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
        );
        const rOk = await fetch(`${baseUrl}/users/safe?name=alice`);
        if (rAtk.status !== 403 || rOk.status !== 200) {
          throw new Error(`post invalid-config statuses: ${rAtk.status}, ${rOk.status}`);
        }
        return "3 malformed configs rejected; previous policy intact";
      }),
    );

    scenarios.push(
      await runScenario("node_full_event_buffer", async () => {
        resetRuntime();
        rt.stopReporter();
        while (rt.bufferedEvents() > 0) {
          rt.drainEventBatch(100);
        }
        const beforeDropped = rt.droppedEvents();
        await runWithContext(
          {
            requestId: "req_node_flood",
            method: "GET",
            route: "/flood",
            inputs: [{ source: "query", path: "n", value: "' OR 1=1 --" }],
          },
          async () => {
            for (let i = 0; i < 1300; i += 1) {
              try {
                await pool.query("SELECT * FROM users WHERE name = '' OR 1=1 --'");
              } catch (err) {
                if (!(err instanceof FirewallBlockedError)) {
                  throw err;
                }
              }
            }
          },
        );
        const buffered = rt.bufferedEvents();
        const droppedDelta = rt.droppedEvents() - beforeDropped;
        if (buffered !== 1000 || droppedDelta < 300) {
          throw new Error(`unexpected buffer state: buffered=${buffered}, dropped=${droppedDelta}`);
        }
        while (rt.bufferedEvents() > 0) {
          rt.drainEventBatch(100);
        }
        return `bounded at ${buffered} events with ${droppedDelta} oldest dropped`;
      }),
    );
  } finally {
    rt.stopReporter();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));
    await pool.end();
  }

  process.stdout.write(`${JSON.stringify({ scenarios })}\n`);
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(1);
});
