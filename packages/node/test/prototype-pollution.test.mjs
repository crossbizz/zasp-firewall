import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";
import test from "node:test";
import {
  getRuntime,
  hookExpressModule,
  hookFastifyModule,
  protect,
  setFaultInjector,
} from "../dist/index.js";
import { withZaspPagesApi, withZaspRoute } from "../dist/nextjs/index.js";

const require = createRequire(import.meta.url);
const express = require("express");
const fastifyFactory = require("fastify");

function startExpressServer(app) {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function rawHttpRequest(baseUrl, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, baseUrl);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Non-JSON response.
          }
          resolve({ status: res.statusCode, text, json });
        });
      },
    );
    req.on("error", reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

test("Express blocks JSON and query prototype pollution, allows benign prose, and fails open", async () => {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.drainEventBatch(500);
  hookExpressModule(express);
  protect();

  let handlerCalls = 0;
  const app = express();
  app.use(express.json());
  app.post("/api/profile", (req, res) => {
    handlerCalls += 1;
    res.json({ ok: true, stage: req.body?.stage ?? null });
  });
  app.get("/api/search", (req, res) => {
    handlerCalls += 1;
    res.json({ ok: true, q: req.query?.q ?? null });
  });

  const { server, baseUrl } = await startExpressServer(app);
  try {
    const canary = "CANARY_PP_SECRET_9911";
    const blockedJson = await rawHttpRequest(
      baseUrl,
      "POST",
      "/api/profile",
      `{"__proto__":{"isAdmin":true,"note":"${canary}"}}`,
      { "content-type": "application/json" },
    );
    assert.equal(blockedJson.status, 403);
    assert.equal(blockedJson.json?.error, "request_blocked");
    assert.ok(blockedJson.json?.request_id);
    assert.equal(blockedJson.text.includes("prototype_pollution"), false);
    assert.equal(blockedJson.text.includes(canary), false);
    assert.equal(handlerCalls, 0);
    assert.equal(({}).isAdmin, undefined);

    const events = rt.drainEventBatch(50).events;
    assert.ok(events.some((e) => e.rule_id === "prototype_pollution"));
    assert.equal(JSON.stringify(events).includes(canary), false);

    const blockedCtor = await rawHttpRequest(
      baseUrl,
      "POST",
      "/api/profile",
      '{"constructor":{"prototype":{"polluted":true}}}',
      { "content-type": "application/json" },
    );
    assert.equal(blockedCtor.status, 403);
    assert.equal(handlerCalls, 0);

    const blockedQuery = await rawHttpRequest(
      baseUrl,
      "GET",
      "/api/search?__proto__[isAdmin]=true",
    );
    assert.equal(blockedQuery.status, 403);
    assert.equal(handlerCalls, 0);

    const blockedCtorQuery = await rawHttpRequest(
      baseUrl,
      "GET",
      "/api/search?constructor[prototype][admin]=1",
    );
    assert.equal(blockedCtorQuery.status, 403);
    assert.equal(handlerCalls, 0);

    const benign = await rawHttpRequest(
      baseUrl,
      "POST",
      "/api/profile",
      JSON.stringify({
        stage: "prototype",
        notes: "We built a constructor prototype for the demo",
      }),
      { "content-type": "application/json" },
    );
    assert.equal(benign.status, 200);
    assert.equal(benign.json?.stage, "prototype");
    assert.equal(handlerCalls, 1);

    setFaultInjector(() => {
      throw new Error("synthetic express ingress fault");
    });
    try {
      const failOpen = await rawHttpRequest(
        baseUrl,
        "GET",
        "/api/search?__proto__[isAdmin]=true&q=ok",
      );
      assert.equal(failOpen.status, 200);
      assert.equal(handlerCalls, 2);
    } finally {
      setFaultInjector(undefined);
      rt.resetCircuitBreaker();
    }
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Fastify blocks JSON and query prototype pollution before parsing, allows benign, and fails open", async () => {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.drainEventBatch(500);
  const hookedFastify = hookFastifyModule(fastifyFactory);

  let handlerCalls = 0;
  const app = hookedFastify();
  app.post("/api/settings", async (req) => {
    handlerCalls += 1;
    return { ok: true, stage: req.body?.stage ?? null };
  });
  app.get("/api/items", async (req) => {
    handlerCalls += 1;
    return { ok: true, topic: req.query?.topic ?? null };
  });

  try {
    const canary = "CANARY_FASTIFY_PP_4422";
    const blockedJson = await app.inject({
      method: "POST",
      url: "/api/settings",
      headers: { "content-type": "application/json" },
      payload: `{"__proto__":{"polluted":"${canary}"}}`,
    });
    assert.equal(blockedJson.statusCode, 403);
    const body = blockedJson.json();
    assert.equal(body.error, "request_blocked");
    assert.ok(body.request_id);
    assert.equal(blockedJson.body.includes("prototype_pollution"), false);
    assert.equal(handlerCalls, 0);

    const events = rt.drainEventBatch(50).events;
    assert.ok(events.some((e) => e.rule_id === "prototype_pollution"));
    assert.equal(JSON.stringify(events).includes(canary), false);

    const blockedQuery = await app.inject({
      method: "GET",
      url: "/api/items?constructor[prototype][role]=root",
    });
    assert.equal(blockedQuery.statusCode, 403);
    assert.equal(handlerCalls, 0);

    const benign = await app.inject({
      method: "POST",
      url: "/api/settings",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({
        stage: "prototype",
        notes: "constructor pattern overview",
      }),
    });
    assert.equal(benign.statusCode, 200);
    assert.equal(benign.json().stage, "prototype");
    assert.equal(handlerCalls, 1);

    setFaultInjector(() => {
      throw new Error("synthetic fastify ingress fault");
    });
    try {
      const failOpen = await app.inject({
        method: "GET",
        url: "/api/items?constructor[prototype][role]=root&topic=safe",
      });
      assert.equal(failOpen.statusCode, 200);
      assert.equal(handlerCalls, 2);
    } finally {
      setFaultInjector(undefined);
      rt.resetCircuitBreaker();
    }
  } finally {
    await app.close();
  }
});

test("Next.js App Router and Pages Router block prototype pollution, allow benign, and fail open", async () => {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.drainEventBatch(500);

  let appCalls = 0;
  const appHandler = withZaspRoute(
    async (request) => {
      appCalls += 1;
      const body = request.method === "POST" ? await request.json() : null;
      return new Response(JSON.stringify({ ok: true, stage: body?.stage ?? null }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
    { route: "/api/next-app" },
  );

  const blockedApp = await appHandler(
    new Request("http://localhost/api/next-app", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"__proto__":{"isAdmin":true}}',
    }),
  );
  assert.equal(blockedApp.status, 403);
  const blockedAppJson = await blockedApp.json();
  assert.equal(blockedAppJson.error, "request_blocked");
  assert.equal(appCalls, 0);

  const blockedAppQuery = await appHandler(
    new Request("http://localhost/api/next-app?__proto__[admin]=1", {
      method: "GET",
    }),
  );
  assert.equal(blockedAppQuery.status, 403);
  assert.equal(appCalls, 0);

  const benignApp = await appHandler(
    new Request("http://localhost/api/next-app", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ stage: "prototype", notes: "constructor" }),
    }),
  );
  assert.equal(benignApp.status, 200);
  assert.equal(appCalls, 1);

  setFaultInjector(() => {
    throw new Error("synthetic next app fault");
  });
  try {
    const failOpenApp = await appHandler(
      new Request("http://localhost/api/next-app?__proto__[admin]=1", {
        method: "GET",
      }),
    );
    assert.equal(failOpenApp.status, 200);
    assert.equal(appCalls, 2);
  } finally {
    setFaultInjector(undefined);
    rt.resetCircuitBreaker();
  }

  let pagesCalls = 0;
  const pagesHandler = withZaspPagesApi(
    async (_req, res) => {
      pagesCalls += 1;
      res.status(200).json({ ok: true });
    },
    { route: "/api/next-pages" },
  );

  const makeMockRes = () => {
    const state = { status: 200, body: null, headersSent: false, headers: {} };
    const res = {
      get headersSent() {
        return state.headersSent;
      },
      setHeader(k, v) {
        state.headers[k.toLowerCase()] = v;
      },
      status(code) {
        state.status = code;
        return res;
      },
      json(body) {
        state.body = body;
        state.headersSent = true;
        return res;
      },
    };
    return { res, state };
  };

  const blockedPagesRes = makeMockRes();
  await pagesHandler(
    {
      method: "POST",
      url: "/api/next-pages",
      headers: { "content-type": "application/json" },
      body: JSON.parse('{"__proto__":{"isAdmin":true}}'),
    },
    blockedPagesRes.res,
  );
  assert.equal(blockedPagesRes.state.status, 403);
  assert.equal(blockedPagesRes.state.body?.error, "request_blocked");
  assert.equal(pagesCalls, 0);

  const blockedPagesQueryRes = makeMockRes();
  await pagesHandler(
    {
      method: "GET",
      url: "/api/next-pages?constructor[prototype][x]=1",
      headers: {},
    },
    blockedPagesQueryRes.res,
  );
  assert.equal(blockedPagesQueryRes.state.status, 403);
  assert.equal(pagesCalls, 0);

  const benignPagesRes = makeMockRes();
  await pagesHandler(
    {
      method: "POST",
      url: "/api/next-pages",
      headers: { "content-type": "application/json" },
      body: { stage: "prototype", notes: "constructor" },
    },
    benignPagesRes.res,
  );
  assert.equal(benignPagesRes.state.status, 200);
  assert.equal(pagesCalls, 1);

  setFaultInjector(() => {
    throw new Error("synthetic next pages fault");
  });
  try {
    const failOpenPagesRes = makeMockRes();
    await pagesHandler(
      {
        method: "GET",
        url: "/api/next-pages?constructor[prototype][x]=1",
        headers: {},
      },
      failOpenPagesRes.res,
    );
    assert.equal(failOpenPagesRes.state.status, 200);
    assert.equal(pagesCalls, 2);
  } finally {
    setFaultInjector(undefined);
    rt.resetCircuitBreaker();
  }
});
