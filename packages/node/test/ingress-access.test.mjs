import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  PolicyWatcher,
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

const POLICY_TOML = `
[firewall]
mode = "block"

[ingress]
blocked_users = ["user_banned_1"]
blocked_ips = [
  "198.51.100.42",
  "203.0.113.0/24",
  "2001:db8:bad::/48",
]
blocked_bots = ["sqlmap", "nikto", "acunetix"]
trusted_proxies = ["127.0.0.1/32", "::1/128"]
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

function sendReq(baseUrl, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method: "GET",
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
    req.end();
  });
}

test("Express enforces blocked IPs/CIDRs, bots, setUser, live reload, and fail-open", async () => {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.drainEventBatch(500);
  hookExpressModule(express);
  protect();
  rt.applyPolicyToml(POLICY_TOML, "test-express");
  assert.equal(rt.hasIngressRules, true);

  let handlerCalls = 0;
  const app = express();
  app.get("/api/orders", (req, res) => {
    if (req.query.user) {
      setUser(String(req.query.user));
    }
    handlerCalls += 1;
    res.json({ ok: true });
  });

  const { server, baseUrl } = await startServer(app);
  try {
    // Exact IPv4 blocked; adjacent allowed.
    const rExact = await sendReq(baseUrl, "/api/orders", {
      "x-forwarded-for": "198.51.100.42",
    });
    assert.equal(rExact.status, 403);
    assert.equal(rExact.json?.error, "request_blocked");
    assert.equal(rExact.text.includes("blocked_ip"), false);
    assert.equal(handlerCalls, 0);

    const rAdj = await sendReq(baseUrl, "/api/orders", {
      "x-forwarded-for": "198.51.100.43",
    });
    assert.equal(rAdj.status, 200);
    assert.equal(handlerCalls, 1);

    // IPv4 CIDR and IPv6 CIDR.
    assert.equal(
      (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "203.0.113.88" })).status,
      403,
    );
    assert.equal(
      (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "203.0.114.88" })).status,
      200,
    );
    assert.equal(
      (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "2001:db8:bad:abcd::1" })).status,
      403,
    );
    assert.equal(
      (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "2001:db8:bae::1" })).status,
      200,
    );

    // Bot User-Agent (case-insensitive) vs normal browser & curl.
    assert.equal(
      (
        await sendReq(baseUrl, "/api/orders", {
          "x-forwarded-for": "198.51.100.1",
          "user-agent": "SqlMap/1.7",
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await sendReq(baseUrl, "/api/orders", {
          "x-forwarded-for": "198.51.100.1",
          "user-agent": "Mozilla/5.0 Chrome/131.0.0.0",
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await sendReq(baseUrl, "/api/orders", {
          "x-forwarded-for": "198.51.100.1",
          "user-agent": "curl/8.7.1",
        })
      ).status,
      200,
    );

    // Post-auth setUser blocking.
    const beforeUser = handlerCalls;
    const rUserBlocked = await sendReq(baseUrl, "/api/orders?user=user_banned_1", {
      "x-forwarded-for": "198.51.100.1",
    });
    assert.equal(rUserBlocked.status, 403);
    assert.equal(handlerCalls, beforeUser);

    const rUserOk = await sendReq(baseUrl, "/api/orders?user=user_good_1", {
      "x-forwarded-for": "198.51.100.1",
    });
    assert.equal(rUserOk.status, 200);
    assert.equal(handlerCalls, beforeUser + 1);

    // Events emitted with metadata_only.
    const events = rt.drainEventBatch(100).events;
    const ruleIds = new Set(events.map((e) => e.rule_id));
    assert.ok(ruleIds.has("ingress.blocked_ip"));
    assert.ok(ruleIds.has("ingress.blocked_bot"));
    assert.ok(ruleIds.has("ingress.blocked_user"));
    for (const ev of events) {
      assert.equal(ev.evidence, undefined);
    }

    // Fail-open on fault injection.
    setFaultInjector(() => {
      throw new Error("synthetic node ingress fault");
    });
    try {
      const failOpen = await sendReq(baseUrl, "/api/orders", {
        "x-forwarded-for": "203.0.113.88",
      });
      assert.equal(failOpen.status, 200);
    } finally {
      setFaultInjector(undefined);
      rt.resetCircuitBreaker();
    }

    // Live policy file reload without restart.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-ingress-"));
    const policyPath = path.join(tmpDir, "zasp-firewall.toml");
    fs.writeFileSync(
      policyPath,
      '[firewall]\nmode = "block"\n[ingress]\nblocked_ips = ["203.0.113.10"]\ntrusted_proxies = ["127.0.0.1/32"]\n',
      "utf8",
    );
    rt.tryApplyPolicyToml(fs.readFileSync(policyPath, "utf8"), `file:${policyPath}`);
    const watcher = new PolicyWatcher(rt, policyPath, 50);
    watcher.start();
    try {
      assert.equal(
        (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "203.0.113.10" })).status,
        403,
      );
      assert.equal(
        (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "198.51.100.99" })).status,
        200,
      );

      fs.writeFileSync(
        policyPath,
        '[firewall]\nmode = "block"\n[ingress]\nblocked_ips = ["198.51.100.99"]\nblocked_bots = ["badcrawler"]\ntrusted_proxies = ["127.0.0.1/32"]\n',
        "utf8",
      );
      let reloaded = false;
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline) {
        const res = await sendReq(baseUrl, "/api/orders", {
          "x-forwarded-for": "198.51.100.99",
        });
        if (res.status === 403) {
          reloaded = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.equal(reloaded, true);
      assert.equal(
        (await sendReq(baseUrl, "/api/orders", { "x-forwarded-for": "203.0.113.10" })).status,
        200,
      );
      assert.equal(
        (
          await sendReq(baseUrl, "/api/orders", {
            "x-forwarded-for": "203.0.113.10",
            "user-agent": "BadCrawler/1.0",
          })
        ).status,
        403,
      );
    } finally {
      watcher.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    rt.reloadEnvConfig();
  }
});

test("Fastify and Next.js App/Pages Router enforce ingress blocked lists", async () => {
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.resetCircuitBreaker();
  rt.applyPolicyToml(POLICY_TOML, "test-fastify-next");

  const hookedFastify = hookFastifyModule(fastifyFactory);
  const app = hookedFastify();
  app.get("/items", async (req) => {
    if (req.query?.user) {
      setUser(String(req.query.user));
    }
    return { ok: true };
  });

  try {
    assert.equal(
      (
        await app.inject({
          method: "GET",
          url: "/items",
          headers: { "x-forwarded-for": "203.0.113.15" },
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "GET",
          url: "/items",
          headers: { "x-forwarded-for": "198.51.100.1", "user-agent": "Nikto/2.5" },
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "GET",
          url: "/items?user=user_banned_1",
          headers: { "x-forwarded-for": "198.51.100.1" },
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "GET",
          url: "/items?user=user_ok",
          headers: { "x-forwarded-for": "198.51.100.1", "user-agent": "curl/8.7.1" },
        })
      ).statusCode,
      200,
    );

    const nextApp = withZaspRoute(
      async (req) => {
        const u = new URL(req.url).searchParams.get("user");
        if (u) setUser(u);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      { route: "/api/next-ingress" },
    );
    assert.equal(
      (
        await nextApp(
          new Request("http://localhost/api/next-ingress", {
            headers: { "x-forwarded-for": "203.0.113.5" },
          }),
        )
      ).status,
      403,
    );
    assert.equal(
      (
        await nextApp(
          new Request("http://localhost/api/next-ingress?user=user_banned_1", {
            headers: { "x-forwarded-for": "198.51.100.5" },
          }),
        )
      ).status,
      403,
    );
    assert.equal(
      (
        await nextApp(
          new Request("http://localhost/api/next-ingress?user=user_ok", {
            headers: { "x-forwarded-for": "198.51.100.5", "user-agent": "Mozilla/5.0" },
          }),
        )
      ).status,
      200,
    );

    const nextPages = withZaspPagesApi(
      async (_req, res) => {
        res.status(200).json({ ok: true });
      },
      { route: "/api/pages-ingress" },
    );
    const mockRes = () => {
      const state = { status: 200, body: null, headersSent: false };
      const res = {
        get headersSent() {
          return state.headersSent;
        },
        setHeader() {},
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
    const rBlocked = mockRes();
    await nextPages(
      {
        method: "GET",
        url: "/api/pages-ingress",
        socket: { remoteAddress: "203.0.113.9" },
        headers: {},
      },
      rBlocked.res,
    );
    assert.equal(rBlocked.state.status, 403);
  } finally {
    await app.close();
    rt.reloadEnvConfig();
  }
});
