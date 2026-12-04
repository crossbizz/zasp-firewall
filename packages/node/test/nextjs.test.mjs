import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import Database from "better-sqlite3";
import {
  getRuntime,
  onBlock,
  protect,
  setFaultInjector,
} from "../dist/index.js";
import {
  ZASP_EXTERNAL_PACKAGES,
  detectNextBundlerBypass,
  getNextBypassReport,
  registerZaspNext,
  withZaspFirewall,
  withZaspPagesApi,
  withZaspRoute,
} from "../dist/nextjs/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../../..");
const req = createRequire(import.meta.url);
const NEXT_APP_DIR = path.resolve(REPO_ROOT, "e2e/node_nextjs");
const NEXT_BIN = req.resolve("next/dist/bin/next");
const REGISTER_PATH = path.resolve(REPO_ROOT, "packages/node/dist/register.js");

function createMemoryDb() {
  const db = new Database(":memory:");
  db.exec(
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total INTEGER);" +
      "INSERT INTO orders (customer, total) VALUES ('alice', 120), ('O''Brien', 240);",
  );
  return db;
}

function createMockPagesRes() {
  const state = {
    statusCode: 200,
    headers: {},
    body: undefined,
    headersSent: false,
  };
  const res = {
    get headersSent() {
      return state.headersSent;
    },
    setHeader(name, value) {
      state.headers[name.toLowerCase()] = value;
      return res;
    },
    status(code) {
      state.statusCode = code;
      return res;
    },
    json(payload) {
      state.body = payload;
      state.headersSent = true;
      return res;
    },
  };
  return { res, state };
}

test("withZaspFirewall configures serverExternalPackages and webpack server externals", () => {
  const userWebpackCalled = [];
  const wrapped = withZaspFirewall({
    reactStrictMode: true,
    serverExternalPackages: ["custom-native-pkg"],
    webpack(config, ctx) {
      userWebpackCalled.push(ctx.isServer);
      return config;
    },
  });

  assert.equal(wrapped.reactStrictMode, true);
  assert.ok(Array.isArray(wrapped.serverExternalPackages));
  assert.ok(wrapped.serverExternalPackages.includes("custom-native-pkg"));
  for (const pkg of ZASP_EXTERNAL_PACKAGES) {
    assert.ok(
      wrapped.serverExternalPackages.includes(pkg),
      `missing ${pkg} in serverExternalPackages`,
    );
  }
  const uniqueCount = new Set(wrapped.serverExternalPackages).size;
  assert.equal(uniqueCount, wrapped.serverExternalPackages.length);

  assert.equal(typeof wrapped.webpack, "function");
  const serverCfg = wrapped.webpack(
    { externals: ["existing-external"], plugins: [] },
    { isServer: true, dir: NEXT_APP_DIR, nextRuntime: "nodejs" },
  );
  assert.ok(Array.isArray(serverCfg.externals));
  assert.ok(serverCfg.externals.includes("existing-external"));
  assert.ok(serverCfg.externals.length > 1);
  assert.ok(serverCfg.plugins.length >= 1);

  const clientCfg = wrapped.webpack(
    { externals: ["existing-external"], plugins: [] },
    { isServer: false, dir: NEXT_APP_DIR },
  );
  assert.deepEqual(clientCfg.externals, ["existing-external"]);
  assert.deepEqual(userWebpackCalled, [true, false]);
});

test("Next.js App Router (withZaspRoute) blocks attacks with 403 without leaking rule_id, allows benign, and fails open", async () => {
  protect();
  const db = createMemoryDb();

  const handler = withZaspRoute(async (request, ctx) => {
    const url = new URL(request.url);
    const params = ctx?.params ? await ctx.params : {};
    let customer = url.searchParams.get("customer") ?? String(params.customer ?? "");
    if (request.method === "POST") {
      const payload = await request.json();
      customer = String(payload?.customer ?? "");
    }
    const rows = db
      .prepare(`SELECT id, customer, total FROM orders WHERE customer = '${customer}'`)
      .all();
    return Response.json({ orders: rows });
  }, { route: "/api/orders" });

  // 1. Query SQL injection -> 403 without leaking rule_id.
  const attackReq = new Request(
    "http://127.0.0.1/api/orders?customer=' OR '1'='1",
    { method: "GET" },
  );
  const attackRes = await handler(attackReq);
  assert.equal(attackRes.status, 403);
  const attackBody = await attackRes.json();
  assert.equal(attackBody.error, "request_blocked");
  assert.match(attackBody.request_id, /^req_/);
  assert.equal(JSON.stringify(attackBody).includes("sql_injection"), false);

  // 2. POST JSON SQL injection -> 403.
  const postAttackReq = new Request("http://127.0.0.1/api/orders", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ customer: "alice' UNION SELECT 1,2,3--" }),
  });
  const postAttackRes = await handler(postAttackReq);
  assert.equal(postAttackRes.status, 403);

  // 3. Dynamic Promise params (Next.js 15 style) attack -> 403.
  const paramAttackRes = await handler(
    new Request("http://127.0.0.1/api/orders/dyn", { method: "GET" }),
    { params: Promise.resolve({ customer: "' OR 1=1 --" }) },
  );
  assert.equal(paramAttackRes.status, 403);

  // 4. Benign request -> 200.
  const benignRes = await handler(
    new Request("http://127.0.0.1/api/orders?customer=alice", { method: "GET" }),
  );
  assert.equal(benignRes.status, 200);
  const benignBody = await benignRes.json();
  assert.equal(benignBody.orders.length, 1);
  assert.equal(benignBody.orders[0].customer, "alice");

  // 5. Custom onBlock handler honored.
  onBlock(({ requestId }) => ({
    status: 451,
    body: { blocked: true, ref: requestId },
  }));
  try {
    const customRes = await handler(
      new Request("http://127.0.0.1/api/orders?customer=' OR '1'='1"),
    );
    assert.equal(customRes.status, 451);
    const customBody = await customRes.json();
    assert.equal(customBody.blocked, true);
  } finally {
    onBlock(undefined);
  }

  // 6. Fault injection -> fails open (200).
  setFaultInjector(() => {
    throw new Error("simulated next app router core fault");
  });
  try {
    const failOpenRes = await handler(
      new Request("http://127.0.0.1/api/orders?customer=' OR '1'='1"),
    );
    assert.equal(failOpenRes.status, 200);
  } finally {
    setFaultInjector(undefined);
    db.close();
  }
});

test("Next.js Pages Router (withZaspPagesApi) blocks attacks with 403, allows benign, and fails open", async () => {
  protect();
  const db = createMemoryDb();

  const pagesHandler = withZaspPagesApi(async (req, res) => {
    const customer =
      req.method === "POST"
        ? String(req.body?.customer ?? "")
        : String(req.query?.customer ?? "");
    const rows = db
      .prepare(`SELECT id, customer, total FROM orders WHERE customer = '${customer}'`)
      .all();
    res.status(200).json({ orders: rows });
  });

  // 1. Attack -> 403, no rule_id leak.
  const attackMock = createMockPagesRes();
  await pagesHandler(
    {
      method: "GET",
      url: "/api/legacy-orders?customer=%27%20OR%20%271%27%3D%271",
      query: { customer: "' OR '1'='1" },
      headers: {},
    },
    attackMock.res,
  );
  assert.equal(attackMock.state.statusCode, 403);
  assert.equal(attackMock.state.body.error, "request_blocked");
  assert.match(attackMock.state.body.request_id, /^req_/);
  assert.equal(JSON.stringify(attackMock.state.body).includes("sql_injection"), false);

  // 2. Benign -> 200.
  const benignMock = createMockPagesRes();
  await pagesHandler(
    {
      method: "GET",
      url: "/api/legacy-orders?customer=alice",
      query: { customer: "alice" },
      headers: {},
    },
    benignMock.res,
  );
  assert.equal(benignMock.state.statusCode, 200);
  assert.equal(benignMock.state.body.orders.length, 1);

  // 3. Fault injection -> fails open (200).
  setFaultInjector(() => {
    throw new Error("simulated next pages router fault");
  });
  try {
    const failOpenMock = createMockPagesRes();
    await pagesHandler(
      {
        method: "GET",
        url: "/api/legacy-orders?customer=%27%20OR%20%271%27%3D%271",
        query: { customer: "' OR '1'='1" },
        headers: {},
      },
      failOpenMock.res,
    );
    assert.equal(failOpenMock.state.statusCode, 200);
  } finally {
    setFaultInjector(undefined);
    db.close();
  }
});

test("Real Next.js production build blocks attacks on App Router + Pages Router and detects unexternalized bypass builds", async () => {
  const tmpRoot =
    process.platform === "win32" && process.env.RUNNER_TEMP
      ? process.env.RUNNER_TEMP
      : os.tmpdir();
  const workDir = fs.mkdtempSync(path.join(tmpRoot, "zasp-nextjs-e2e-"));
  const appCopy = path.join(workDir, "app");
  const protectedDist = path.join(appCopy, ".next-protected");
  const bypassedDist = path.join(appCopy, ".next-bypassed");

  // Copy sample app to temp directory and assemble a lightweight symlinked node_modules
  // containing packages/node/node_modules plus @zasp/firewall so real `next build` and
  // production server run cleanly with zero repo pollution.
  fs.cpSync(NEXT_APP_DIR, appCopy, { recursive: true });
  const nodeModulesSrc = path.resolve(REPO_ROOT, "packages/node/node_modules");
  const appNodeModules = path.join(appCopy, "node_modules");
  fs.mkdirSync(appNodeModules, { recursive: true });
  const dirLinkType = process.platform === "win32" ? "junction" : "dir";
  for (const entry of fs.readdirSync(nodeModulesSrc)) {
    if (entry === "@zasp" || entry === ".package-lock.json") continue;
    const srcPath = path.join(nodeModulesSrc, entry);
    const dstPath = path.join(appNodeModules, entry);
    if (fs.statSync(srcPath).isDirectory()) {
      fs.symlinkSync(srcPath, dstPath, dirLinkType);
    } else {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
  const zaspScopeDir = path.join(appNodeModules, "@zasp");
  fs.mkdirSync(zaspScopeDir, { recursive: true });
  fs.symlinkSync(
    path.resolve(REPO_ROOT, "packages/node"),
    path.join(zaspScopeDir, "firewall"),
    dirLinkType,
  );

  const runNextBuild = (distDir, extraEnv) => {
    const relDist = path.relative(appCopy, distDir);
    const result = spawnSync(
      process.execPath,
      [NEXT_BIN, "build", appCopy],
      {
        cwd: appCopy,
        env: {
          ...process.env,
          NEXT_TELEMETRY_DISABLED: "1",
          ZASP_NEXT_DIST_DIR: relDist,
          ...extraEnv,
        },
        encoding: "utf8",
        timeout: 90_000,
      },
    );
    assert.equal(
      result.status,
      0,
      `next build failed:\nSTDOUT:\n${result.stdout}\nSTDERR:\n${result.stderr}`,
    );
  };

  let serverProc;
  try {
    // --- A. Real production build WITH withZaspFirewall ---
    runNextBuild(protectedDist, { ZASP_SKIP_NEXT_PLUGIN: "0" });

    const manifestPath = path.join(protectedDist, "zasp-next-manifest.json");
    assert.ok(fs.existsSync(manifestPath), "zasp-next-manifest.json must be emitted during build");

    const cleanReport = detectNextBundlerBypass({
      cwd: appCopy,
      distDir: path.relative(appCopy, protectedDist),
    });
    assert.equal(cleanReport.detected, false, `unexpected bypass report: ${JSON.stringify(cleanReport)}`);
    assert.equal(cleanReport.manifestFound, true);

    // Start real production Next.js server with --import @zasp/firewall/register
    serverProc = spawn(
      process.execPath,
      [
        "--import",
        pathToFileURL(REGISTER_PATH).href,
        path.join(appCopy, "server.mjs"),
      ],
      {
        cwd: appCopy,
        env: {
          ...process.env,
          NODE_ENV: "production",
          NEXT_TELEMETRY_DISABLED: "1",
          ZASP_FIREWALL_MODE: "block",
          ZASP_NEXT_DIST_DIR: path.relative(appCopy, protectedDist),
          PORT: "0",
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );

    const serverLogs = [];
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Next.js server startup timed out. Logs:\n${serverLogs.join("")}`));
      }, 30_000);
      const onData = (chunk) => {
        const text = chunk.toString("utf8");
        serverLogs.push(text);
        const m = /LISTENING:(\d+)/.exec(text);
        if (m) {
          clearTimeout(timer);
          resolve(Number.parseInt(m[1], 10));
        }
      };
      serverProc.stdout.on("data", onData);
      serverProc.stderr.on("data", onData);
      serverProc.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Next.js server exited early (${code}). Logs:\n${serverLogs.join("")}`));
      });
    });

    const base = `http://127.0.0.1:${port}`;

    // App Router SQLi GET -> 403 without rule_id
    const appSqliGet = await fetch(
      `${base}/api/orders?customer=${encodeURIComponent("' OR '1'='1")}`,
    );
    assert.equal(appSqliGet.status, 403);
    const appSqliBody = await appSqliGet.json();
    assert.equal(appSqliBody.error, "request_blocked");
    assert.match(appSqliBody.request_id, /^req_/);
    assert.equal(JSON.stringify(appSqliBody).includes("sql_injection"), false);

    // App Router SQLi POST JSON -> 403
    const appSqliPost = await fetch(`${base}/api/orders`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ customer: "alice' UNION SELECT 1,2,3--" }),
    });
    assert.equal(appSqliPost.status, 403);

    // App Router path traversal -> 403
    const appPathAttack = await fetch(
      `${base}/api/orders?file=${encodeURIComponent("../../etc/passwd")}`,
    );
    assert.equal(appPathAttack.status, 403);

    // App Router benign file read -> 200
    const appBenignFile = await fetch(`${base}/api/orders?file=welcome.txt`);
    assert.equal(appBenignFile.status, 200);
    const appBenignFileJson = await appBenignFile.json();
    assert.ok(appBenignFileJson.content.includes("Welcome"));

    // App Router benign -> 200
    const appBenign = await fetch(`${base}/api/orders?customer=alice`);
    assert.equal(appBenign.status, 200);
    const appBenignJson = await appBenign.json();
    assert.equal(appBenignJson.orders[0].customer, "alice");

    // Pages Router SQLi GET -> 403 without rule_id
    const pagesSqli = await fetch(
      `${base}/api/legacy-orders?customer=${encodeURIComponent("' OR '1'='1")}`,
    );
    assert.equal(pagesSqli.status, 403);
    const pagesSqliBody = await pagesSqli.json();
    assert.equal(pagesSqliBody.error, "request_blocked");
    assert.match(pagesSqliBody.request_id, /^req_/);
    assert.equal(JSON.stringify(pagesSqliBody).includes("sql_injection"), false);

    // Pages Router benign -> 200
    const pagesBenign = await fetch(`${base}/api/legacy-orders?customer=alice`);
    assert.equal(pagesBenign.status, 200);
    const pagesBenignJson = await pagesBenign.json();
    assert.equal(pagesBenignJson.orders[0].customer, "alice");

    // Fault injection fails open -> 200
    const faultRes = await fetch(
      `${base}/api/orders?customer=${encodeURIComponent("' OR '1'='1")}&__fault=1`,
    );
    assert.equal(faultRes.status, 200);

    // --- B. Real production build WITHOUT withZaspFirewall (bypass detection) ---
    runNextBuild(bypassedDist, { ZASP_SKIP_NEXT_PLUGIN: "1" });
    assert.equal(
      fs.existsSync(path.join(bypassedDist, "zasp-next-manifest.json")),
      false,
    );

    const warnings = [];
    const origWarn = console.warn;
    console.warn = (...args) => {
      warnings.push(args.join(" "));
    };
    try {
      const report = registerZaspNext({
        cwd: appCopy,
        distDir: path.relative(appCopy, bypassedDist),
      });
      assert.equal(report.detected, true);
      assert.equal(report.manifestFound, false);
      assert.ok(
        report.bypassedPackages.includes("openai"),
        `Expected bypassedPackages to detect bundled 'openai', got: ${JSON.stringify(report.bypassedPackages)}`,
      );
      assert.ok(report.warnings.length > 0);
      assert.equal(getNextBypassReport()?.detected, true);
      assert.ok(
        warnings.some((w) => w.includes("withZaspFirewall") && w.includes("bypass")),
        `Expected actionable bypass warning in console.warn, got: ${JSON.stringify(warnings)}`,
      );
      const bypassedStatuses = getRuntime()
        .getHookStatuses()
        .filter((s) => s.state === "bypassed");
      assert.ok(
        bypassedStatuses.length > 0,
        `Expected bypassed hook status in runtime, got: ${JSON.stringify(getRuntime().getHookStatuses())}`,
      );
    } finally {
      console.warn = origWarn;
    }
  } finally {
    if (serverProc && serverProc.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            serverProc.kill("SIGKILL");
          } catch {
            // already exited
          }
          resolve();
        }, 2000);
        timer.unref?.();
        serverProc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
        try {
          serverProc.kill("SIGTERM");
        } catch {
          clearTimeout(timer);
          resolve();
        }
      });
    }
    try {
      fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    } catch {
      // Best-effort temp cleanup on Windows where native addon handles may linger briefly.
    }
  }
});
