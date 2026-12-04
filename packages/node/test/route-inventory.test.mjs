import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import express from "express";
import Fastify from "fastify";
import {
  DiscoveryTracker,
  attachFastifyHooks,
  getRuntime,
  hookExpressModule,
  protect,
} from "../dist/index.js";
import { withZaspPagesApi, withZaspRoute } from "../dist/nextjs/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function findPython() {
  if (process.env.PYTHON) return process.env.PYTHON;
  const winVenv = path.join(REPO_ROOT, ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winVenv)) return winVenv;
  const unixVenv = path.join(REPO_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(unixVenv)) return unixVenv;
  return process.platform === "win32" ? "python" : "python3";
}

async function startMockZasp(token) {
  const child = spawn(findPython(), ["-m", "tools.mock_zasp", "--port", "0", "--token", token], {
    cwd: REPO_ROOT,
    env: { ...process.env, PYTHONPATH: REPO_ROOT },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const url = await new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("mock_zasp startup timeout")), 10_000);
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const m = /http:\/\/127\.0\.0\.1:\d+/.exec(buf);
      if (m) {
        clearTimeout(timer);
        resolve(m[0]);
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`mock_zasp exited early: ${code}`));
    });
  });

  return {
    url,
    close: () =>
      new Promise((resolve) => {
        if (child.exitCode !== null || child.killed) {
          resolve();
          return;
        }
        const forceTimer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {}
          resolve();
        }, 3000);
        child.once("exit", () => {
          clearTimeout(forceTimer);
          resolve();
        });
        child.stdout?.destroy();
        child.stderr?.destroy();
        child.kill();
      }),
  };
}

async function fetchStatus(url, init) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(2000) });
  await res.text();
  return res.status;
}

test("Node route inventory captures Express, Fastify, and Next.js routes and flushes schema-valid inventory to mock_zasp", async () => {
  protect();
  hookExpressModule(express);

  const runtime = getRuntime();
  runtime.discovery.reset();
  runtime.stopReporter();

  const promptCanary = "ZASP_CANARY_PROMPT_SECRET_DO_NOT_LEAK";
  const apiCanary = "sk-zasp-canary-secret-token-9876543210";
  const token = "zasp_live_node_route_inv_token_123456";
  const mockZasp = await startMockZasp(token);

  // 1. Express app (including mounted router)
  const expApp = express();
  expApp.use(express.json());
  expApp.get("/orders/:id", (req, res) => res.json({ id: req.params.id }));
  expApp.post("/orders/search", (_req, res) => res.json({ ok: true }));
  const usersRouter = express.Router();
  usersRouter.delete("/:userId", (req, res) => res.json({ deleted: req.params.userId }));
  expApp.use("/users", usersRouter);

  const expServer = await new Promise((resolve) => {
    const srv = expApp.listen(0, "127.0.0.1", () => resolve(srv));
  });
  const expPort = expServer.address().port;

  // 2. Fastify app
  const fastifyApp = Fastify();
  attachFastifyHooks(fastifyApp);
  fastifyApp.get("/fastify/items/:itemId", async (req) => ({ id: req.params.itemId }));
  fastifyApp.post("/fastify/checkout", async () => ({ ok: true }));
  await fastifyApp.ready();

  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevSvc = process.env.ZASP_SERVICE;

  try {
    process.env.ZASP_URL = mockZasp.url;
    process.env.ZASP_TOKEN = token;
    process.env.ZASP_SERVICE = "orders-api-node";
    runtime.reloadEnvConfig();

    // Exercise Express
    assert.equal(
      await fetchStatus(
        `http://127.0.0.1:${expPort}/orders/42?q=${encodeURIComponent(promptCanary)}`,
        { headers: { authorization: `Bearer ${apiCanary}` } },
      ),
      200,
    );
    assert.equal(await fetchStatus(`http://127.0.0.1:${expPort}/orders/99`), 200);
    assert.equal(
      await fetchStatus(`http://127.0.0.1:${expPort}/orders/search?secret=${apiCanary}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiCanary}`,
        },
        body: JSON.stringify({ q: promptCanary, key: apiCanary }),
      }),
      200,
    );
    assert.equal(
      await fetchStatus(
        `http://127.0.0.1:${expPort}/users/550e8400-e29b-41d4-a716-446655440000`,
        { method: "DELETE" },
      ),
      200,
    );
    // Unmatched 404 probe carrying canary must NOT pollute inventory.
    assert.equal(
      await fetchStatus(`http://127.0.0.1:${expPort}/unknown/${promptCanary}`),
      404,
    );

    // Exercise Fastify via inject
    assert.equal(
      (
        await fastifyApp.inject({
          method: "GET",
          url: `/fastify/items/77?secret=${apiCanary}`,
        })
      ).statusCode,
      200,
    );
    assert.equal(
      (
        await fastifyApp.inject({
          method: "POST",
          url: "/fastify/checkout",
          headers: { "content-type": "application/json" },
          payload: JSON.stringify({ prompt: promptCanary }),
        })
      ).statusCode,
      200,
    );
    assert.equal(
      (
        await fastifyApp.inject({
          method: "GET",
          url: `/fastify/missing/${promptCanary}`,
        })
      ).statusCode,
      404,
    );

    // Exercise Next.js App Router & Pages Router
    const appHandler = withZaspRoute(
      async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    const nextResp = await appHandler(
      new Request(`http://localhost/api/next/orders/42?q=${encodeURIComponent(promptCanary)}`, {
        method: "GET",
        headers: { authorization: `Bearer ${apiCanary}` },
      }),
    );
    assert.equal(nextResp.status, 200);

    const pagesHandler = withZaspPagesApi(
      (_req, res) => {
        res.statusCode = 200;
        res.end?.("ok");
      },
      { route: "/api/pages/widgets/[id]" },
    );
    await pagesHandler(
      {
        method: "PUT",
        url: `/api/pages/widgets/123?secret=${apiCanary}`,
        headers: { authorization: `Bearer ${apiCanary}` },
        body: { text: promptCanary },
      },
      { statusCode: 200, end: () => {} },
    );

    const flushed = await runtime.flushInventory();
    assert.equal(flushed, true);

    const stateResp = await fetch(`${mockZasp.url}/_mock/state`);
    assert.equal(stateResp.status, 200);
    const state = await stateResp.json();
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
    assert.ok(state.inventories_count >= 1);

    const inv = state.inventories[state.inventories.length - 1];
    assert.equal(inv.schema, "zasp.firewall.inventory/v1");
    assert.equal(inv.service, "orders-api-node");

    const routes = new Set((inv.routes ?? []).map((r) => `${r.method} ${r.route}`));
    assert.ok(routes.has("GET /orders/:id"), `missing GET /orders/:id in ${[...routes]}`);
    assert.ok(routes.has("POST /orders/search"), `missing POST /orders/search in ${[...routes]}`);
    assert.ok(routes.has("DELETE /users/:userId"), `missing DELETE /users/:userId in ${[...routes]}`);
    assert.ok(routes.has("GET /fastify/items/:itemId"), `missing GET /fastify/items/:itemId in ${[...routes]}`);
    assert.ok(routes.has("POST /fastify/checkout"), `missing POST /fastify/checkout in ${[...routes]}`);
    assert.ok(routes.has("GET /api/next/orders/:id"), `missing GET /api/next/orders/:id in ${[...routes]}`);
    assert.ok(routes.has("PUT /api/pages/widgets/[id]"), `missing PUT /api/pages/widgets/[id] in ${[...routes]}`);

    assert.equal(routes.has("GET /orders/42"), false);
    assert.equal(routes.has("GET /orders/99"), false);
    assert.equal([...routes].some((r) => r.includes("unknown") || r.includes("missing")), false);

    const serialized = JSON.stringify(inv);
    assert.equal(serialized.includes(promptCanary), false);
    assert.equal(serialized.includes(apiCanary), false);
    assert.equal(serialized.includes("Bearer"), false);
    assert.equal(serialized.includes("secret="), false);
  } finally {
    runtime.stopReporter();
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevSvc === undefined) delete process.env.ZASP_SERVICE;
    else process.env.ZASP_SERVICE = prevSvc;
    runtime.reloadEnvConfig();
    await new Promise((resolve) => {
      expServer.closeAllConnections?.();
      expServer.close(() => resolve());
    });
    await fastifyApp.close();
    await mockZasp.close();
  }
});

test("Node DiscoveryTracker normalizes dynamic segments and enforces bounded route cap", () => {
  const tracker = new DiscoveryTracker(512, 256, 4);
  tracker.recordRoute("get", "/orders/42?q=secret#frag");
  tracker.recordRoute("GET", "/orders/99");
  tracker.recordRoute("delete", "/users/550e8400-e29b-41d4-a716-446655440000");
  tracker.recordRoute("post", "/docs/507f1f77bcf86cd799439011/tags");
  tracker.recordRoute("get", "/alpha");
  tracker.recordRoute("get", "/beta-over-cap");

  const routes = tracker.snapshotRoutes();
  assert.equal(routes.length, 4);
  const pairs = new Set(routes.map((r) => `${r.method} ${r.route}`));
  assert.ok(pairs.has("GET /orders/:id"));
  assert.ok(pairs.has("DELETE /users/:id"));
  assert.ok(pairs.has("POST /docs/:id/tags"));
  assert.ok(pairs.has("GET /alpha"));
  assert.equal(pairs.has("GET /beta-over-cap"), false);
});
