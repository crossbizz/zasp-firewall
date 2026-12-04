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
  setUser,
} from "../dist/index.js";
import { withZaspPagesApi, withZaspRoute } from "../dist/nextjs/index.js";

const require = createRequire(import.meta.url);
const express = require("express");
const fastifyFactory = require("fastify");

const RATE_LIMIT_TOML = `
[firewall]
mode = "block"

[ingress]
trusted_proxies = ["127.0.0.1/32", "::1/128"]

[[rate_limits]]
route = "/api/login"
method = "POST"
key = "ip"
max_requests = 100
window_secs = 60

[[rate_limits]]
route = "/api/orders/*"
method = "GET"
key = "user"
max_requests = 20
window_secs = 60
`;

const WINDOW_RESET_TOML = `
[firewall]
mode = "block"

[ingress]
trusted_proxies = ["127.0.0.1/32", "::1/128"]

[[rate_limits]]
route = "/api/reset-test"
method = "GET"
key = "ip"
max_requests = 3
window_secs = 1
`;

function startServer(app) {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function sendReq(baseUrl, method, reqPath, headers = {}, bodyStr = "") {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const reqHeaders = { ...headers };
    if (bodyStr) {
      reqHeaders["content-type"] = "application/json";
      reqHeaders["content-length"] = String(Buffer.byteLength(bodyStr));
    }
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (bodyStr) {
      req.write(bodyStr);
    }
    req.end();
  });
}

function resetRuntime() {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.drainEventBatch(500);
  return rt;
}

test("Express concurrent 200-request burst enforces IP & user rate limits within 5% and emits metadata-only events", async () => {
  protect();
  hookExpressModule(express);
  const rt = resetRuntime();
  rt.applyPolicyToml(RATE_LIMIT_TOML, "test-rl-express");
  assert.equal(rt.hasIngressRules, true);

  const app = express();
  app.use(express.json());
  app.post("/api/login", (_req, res) => res.json({ ok: true }));
  app.get("/api/orders/:id", (req, res) => {
    if (typeof req.query?.user === "string") {
      setUser(req.query.user);
    }
    res.json({ ok: true, id: req.params.id });
  });

  const canary = "CANARY_NODE_RL_SECRET_84";
  const { server, baseUrl } = await startServer(app);
  try {
    // 200 concurrent requests against max_requests = 100 on POST /api/login.
    const responses = await Promise.all(
      Array.from({ length: 200 }, () =>
        sendReq(
          baseUrl,
          "POST",
          "/api/login",
          { "x-forwarded-for": "198.51.100.10" },
          JSON.stringify({ password: canary }),
        ),
      ),
    );

    const allowed = responses.filter((r) => r.status === 200);
    const blocked = responses.filter((r) => r.status === 429);
    assert.equal(allowed.length + blocked.length, 200);
    assert.ok(allowed.length >= 95 && allowed.length <= 105);
    assert.equal(allowed.length, 100);
    assert.equal(blocked.length, 100);

    const sample = blocked[0];
    assert.ok(Number(sample.headers["retry-after"]) >= 1);
    const parsed = JSON.parse(sample.text);
    assert.equal(parsed.error, "rate_limited");
    assert.ok(typeof parsed.request_id === "string" && parsed.request_id.length > 0);
    assert.ok(!sample.text.includes("ingress.rate_limit"));

    // Different IP is completely unaffected.
    const otherIp = await sendReq(baseUrl, "POST", "/api/login", {
      "x-forwarded-for": "198.51.100.11",
    });
    assert.equal(otherIp.status, 200);

    // Concurrent per-user burst on GET /api/orders/* (max_requests = 20).
    const userResps = await Promise.all(
      Array.from({ length: 40 }, (_, i) =>
        sendReq(baseUrl, "GET", `/api/orders/${i}?user=user_alpha`, {
          "x-forwarded-for": "198.51.100.20",
        }),
      ),
    );
    assert.equal(userResps.filter((r) => r.status === 200).length, 20);
    assert.equal(userResps.filter((r) => r.status === 429).length, 20);

    // Different user on same route gets full quota.
    const otherUser = await sendReq(baseUrl, "GET", "/api/orders/999?user=user_beta", {
      "x-forwarded-for": "198.51.100.20",
    });
    assert.equal(otherUser.status, 200);

    // Drained events are metadata_only and never leak request body canary.
    const batch = rt.drainEventBatch(500);
    const rlEvents = batch.events.filter((e) => e.rule_id === "ingress.rate_limit");
    assert.ok(rlEvents.length >= 1);
    assert.ok(rlEvents.every((e) => e.category === "ingress"));
    assert.ok(!JSON.stringify(batch).includes(canary));
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    rt.drainEventBatch(1000);
    rt.reloadEnvConfig();
  }
});

test("Fastify concurrent 200-request burst enforces IP & user rate limits", async () => {
  protect();
  hookFastifyModule(fastifyFactory);
  const rt = resetRuntime();
  rt.applyPolicyToml(RATE_LIMIT_TOML, "test-rl-fastify");

  const app = fastifyFactory();
  app.post("/api/login", async () => ({ ok: true }));
  app.get("/api/orders/:id", async (req) => {
    if (typeof req.query?.user === "string") {
      setUser(req.query.user);
    }
    return { ok: true };
  });

  try {
    const resps = await Promise.all(
      Array.from({ length: 200 }, () =>
        app.inject({
          method: "POST",
          url: "/api/login",
          remoteAddress: "127.0.0.1",
          headers: { "x-forwarded-for": "203.0.113.50" },
        }),
      ),
    );
    assert.equal(resps.filter((r) => r.statusCode === 200).length, 100);
    assert.equal(resps.filter((r) => r.statusCode === 429).length, 100);

    const blocked = resps.find((r) => r.statusCode === 429);
    assert.ok(Number(blocked.headers["retry-after"]) >= 1);
    assert.equal(blocked.json().error, "rate_limited");

    const otherIp = await app.inject({
      method: "POST",
      url: "/api/login",
      remoteAddress: "127.0.0.1",
      headers: { "x-forwarded-for": "203.0.113.51" },
    });
    assert.equal(otherIp.statusCode, 200);

    const userResps = await Promise.all(
      Array.from({ length: 40 }, (_, i) =>
        app.inject({
          method: "GET",
          url: `/api/orders/${i}?user=alice`,
          remoteAddress: "127.0.0.1",
          headers: { "x-forwarded-for": "203.0.113.52" },
        }),
      ),
    );
    assert.equal(userResps.filter((r) => r.statusCode === 200).length, 20);
    assert.equal(userResps.filter((r) => r.statusCode === 429).length, 20);
  } finally {
    await app.close();
    rt.drainEventBatch(1000);
    rt.reloadEnvConfig();
  }
});

test("Next.js App & Pages Router enforce user rate limits with HTTP 429 + Retry-After", async () => {
  protect();
  const rt = resetRuntime();
  rt.applyPolicyToml(RATE_LIMIT_TOML, "test-rl-next");

  const appHandler = withZaspRoute(
    async (req) => {
      const uid = new URL(req.url).searchParams.get("user");
      if (uid) {
        setUser(uid);
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    { route: "/api/orders/app" },
  );

  const pagesHandler = withZaspPagesApi(
    async (req, res) => {
      if (typeof req.query?.user === "string") {
        setUser(req.query.user);
      }
      res.status(200).json({ ok: true });
    },
    { route: "/api/orders/pages" },
  );

  try {
    // 25 calls for next_u1 -> 20 allowed, 5 blocked with 429 + Retry-After.
    const appResps = await Promise.all(
      Array.from({ length: 25 }, () =>
        appHandler(new Request("http://localhost/api/orders/app?user=next_u1")),
      ),
    );
    assert.equal(appResps.filter((r) => r.status === 200).length, 20);
    assert.equal(appResps.filter((r) => r.status === 429).length, 5);
    const blockedApp = appResps.find((r) => r.status === 429);
    assert.ok(Number(blockedApp.headers.get("retry-after")) >= 1);
    assert.equal((await blockedApp.json()).error, "rate_limited");

    // Pages Router shares the same user bucket key on /api/orders/*.
    let pagesStatus = 0;
    const pagesHeaders = {};
    let pagesBody;
    await pagesHandler(
      {
        method: "GET",
        url: "/api/orders/pages?user=next_u1",
        query: { user: "next_u1" },
        headers: {},
        socket: { remoteAddress: "127.0.0.1" },
      },
      {
        headersSent: false,
        setHeader(k, v) {
          pagesHeaders[k.toLowerCase()] = String(v);
        },
        status(code) {
          pagesStatus = code;
          return this;
        },
        json(obj) {
          pagesBody = obj;
        },
      },
    );
    assert.equal(pagesStatus, 429);
    assert.ok(Number(pagesHeaders["retry-after"]) >= 1);
    assert.equal(pagesBody.error, "rate_limited");
  } finally {
    rt.drainEventBatch(1000);
    rt.reloadEnvConfig();
  }
});

test("Rate limit window resets cleanly and fails open under fault injection", async () => {
  protect();
  hookExpressModule(express);
  const rt = resetRuntime();
  rt.applyPolicyToml(WINDOW_RESET_TOML, "test-rl-window");

  const app = express();
  app.get("/api/reset-test", (_req, res) => res.json({ ok: true }));
  const { server, baseUrl } = await startServer(app);
  try {
    for (let i = 0; i < 3; i += 1) {
      const r = await sendReq(baseUrl, "GET", "/api/reset-test", {
        "x-forwarded-for": "198.51.100.88",
      });
      assert.equal(r.status, 200);
    }
    const blocked = await sendReq(baseUrl, "GET", "/api/reset-test", {
      "x-forwarded-for": "198.51.100.88",
    });
    assert.equal(blocked.status, 429);

    // Fault injection fails open even when rate limit is exhausted.
    const beforeErrs = rt.internalErrors;
    setFaultInjector(() => {
      throw new Error("synthetic node rate-limit fault");
    });
    try {
      const allowedOnFault = await sendReq(baseUrl, "GET", "/api/reset-test", {
        "x-forwarded-for": "198.51.100.88",
      });
      assert.equal(allowedOnFault.status, 200);
      assert.ok(rt.internalErrors > beforeErrs);
    } finally {
      setFaultInjector(undefined);
      rt.resetCircuitBreaker();
    }

    // Wait past the 1-second window -> quota resets cleanly.
    await new Promise((resolve) => setTimeout(resolve, 1150));
    const afterReset = await sendReq(baseUrl, "GET", "/api/reset-test", {
      "x-forwarded-for": "198.51.100.88",
    });
    assert.equal(afterReset.status, 200);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    rt.drainEventBatch(1000);
    rt.reloadEnvConfig();
  }
});
