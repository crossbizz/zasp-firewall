import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";

import Database from "better-sqlite3";
import express from "express";
import Fastify from "fastify";
import {
  FirewallBlockedError,
  onBlock,
  protect,
  setAgent,
  setUser,
} from "../dist/index.js";
import { RequestContext, runWithContext } from "../dist/context.js";
import { scanText } from "../dist/guardrail-scan.js";
import { withZaspPagesApi, withZaspRoute } from "../dist/nextjs/index.js";
import { getRuntime } from "../dist/runtime.js";
import {
  formatDetectionLine,
  formatStartupLine,
  resolveBlockedResponse,
} from "../dist/ux.js";

test("start-up line snapshots match spec and never leak token", () => {
  const standalone = formatStartupLine({
    version: "0.1.0",
    mode: "block",
    hooks: ["express", "pg", "openai", "mcp"],
  });
  assert.equal(
    standalone,
    "zasp-firewall 0.1.0 active · mode=block · hooks: express, pg, openai, mcp · zasp: not configured (findings in this log)",
  );

  const secretToken = "zasp_sensor_v1.node_startup_secret_tok";
  const configured = formatStartupLine({
    version: "0.1.0",
    mode: "monitor",
    hooks: ["express", "pg"],
    zaspUrl: "https://app.zasp.io:8443/v1?x=1",
    zaspToken: secretToken,
  });
  assert.equal(
    configured,
    "zasp-firewall 0.1.0 active · mode=monitor · hooks: express, pg · zasp: app.zasp.io:8443",
  );
  assert.ok(!configured.includes(secretToken));
});

test("detection line snapshots match spec for BLOCKED, MONITORED, and REDACTED", () => {
  assert.equal(
    formatDetectionLine({
      action: "block",
      ruleId: "sql_injection",
      method: "POST",
      route: "/orders/search",
      inputSource: "body.filters.name",
      callsite: "app/orders.ts:88",
      requestId: "req_98234",
    }),
    "zasp-firewall BLOCKED sql_injection · POST /orders/search · input body.filters.name · app/orders.ts:88 · req_98234",
  );

  assert.equal(
    formatDetectionLine({
      action: "monitor",
      ruleId: "injection.instruction_override",
      method: "POST",
      route: "/ai/chat",
      inputSource: "llm.input",
      callsite: "app/chat.ts:42",
      requestId: "req_98235",
    }),
    "zasp-firewall MONITORED injection.instruction_override · POST /ai/chat · input llm.input · app/chat.ts:42 · req_98235",
  );

  assert.equal(
    formatDetectionLine({
      action: "redact",
      ruleId: "pii.us_ssn",
      method: "POST",
      route: "/ai/chat",
      inputSource: "llm.input",
      callsite: "app/chat.ts:44",
      requestId: "req_98236",
      agentId: "agent-support-1",
    }),
    "zasp-firewall REDACTED pii.us_ssn · POST /ai/chat · input llm.input · app/chat.ts:44 · req_98236 · agent agent-support-1",
  );
});

test("default 403 body and custom onBlock (status, body, headers, fail-open) across Express, Fastify, and Next.js", async () => {
  protect();
  try {
    // --- Express ---
    const expApp = express();
    expApp.get("/blocked", () => {
      throw new FirewallBlockedError("sql_injection", "req_exp_403");
    });
    const expServer = await new Promise((resolve) => {
      const s = expApp.listen(0, "127.0.0.1", () => resolve(s));
    });
    const expPort = expServer.address().port;
    try {
      // Default 403
      onBlock(undefined);
      const r1 = await fetch(`http://127.0.0.1:${expPort}/blocked`);
      assert.equal(r1.status, 403);
      assert.ok((r1.headers.get("content-type") ?? "").includes("application/json"));
      const b1 = await r1.json();
      assert.deepEqual(b1, { error: "request_blocked", request_id: "req_exp_403" });
      assert.ok(!JSON.stringify(b1).includes("sql_injection"));

      // Custom onBlock with status, body, headers
      onBlock((ctx) => ({
        status: 429,
        body: { error: "custom_denied", trace: ctx.requestId },
        headers: { "X-Zasp-Custom": "node-applied" },
      }));
      const r2 = await fetch(`http://127.0.0.1:${expPort}/blocked`);
      assert.equal(r2.status, 429);
      assert.equal(r2.headers.get("x-zasp-custom"), "node-applied");
      assert.deepEqual(await r2.json(), { error: "custom_denied", trace: "req_exp_403" });

      // Throwing onBlock fails open to default 403
      onBlock(() => {
        throw new Error("boom in onBlock");
      });
      const r3 = await fetch(`http://127.0.0.1:${expPort}/blocked`);
      assert.equal(r3.status, 403);
      assert.deepEqual(await r3.json(), { error: "request_blocked", request_id: "req_exp_403" });
    } finally {
      expServer.close();
    }

    // --- Fastify ---
    onBlock((ctx) => ({
      status: 429,
      body: { error: "custom_fastify", trace: ctx.requestId },
      headers: { "X-Zasp-Custom": "fastify-applied" },
    }));
    const fast = Fastify();
    fast.get("/blocked", async () => {
      throw new FirewallBlockedError("sql_injection", "req_fast_403");
    });
    const fastRes = await fast.inject({ method: "GET", url: "/blocked" });
    assert.equal(fastRes.statusCode, 429);
    assert.equal(fastRes.headers["x-zasp-custom"], "fastify-applied");
    assert.deepEqual(fastRes.json(), { error: "custom_fastify", trace: "req_fast_403" });
    await fast.close();

    // --- Next.js App Router & Pages Router ---
    const appHandler = withZaspRoute(
      async () => {
        throw new FirewallBlockedError("sql_injection", "req_next_app_403");
      },
      { route: "/api/orders" },
    );
    const nextResp = await appHandler(new Request("http://localhost/api/orders"));
    assert.equal(nextResp.status, 429);
    assert.equal(nextResp.headers.get("x-zasp-custom"), "fastify-applied");
    assert.deepEqual(await nextResp.json(), {
      error: "custom_fastify",
      trace: "req_next_app_403",
    });

    const pagesHeaders = {};
    let pagesStatus = 0;
    let pagesBody = null;
    const pagesHandler = withZaspPagesApi(
      async () => {
        throw new FirewallBlockedError("sql_injection", "req_next_pages_403");
      },
      { route: "/api/legacy" },
    );
    await pagesHandler(
      { method: "GET", url: "/api/legacy", headers: {} },
      {
        setHeader(k, v) {
          pagesHeaders[k.toLowerCase()] = v;
        },
        status(code) {
          pagesStatus = code;
          return this;
        },
        json(b) {
          pagesBody = b;
        },
      },
    );
    assert.equal(pagesStatus, 429);
    assert.equal(pagesHeaders["x-zasp-custom"], "fastify-applied");
    assert.deepEqual(pagesBody, { error: "custom_fastify", trace: "req_next_pages_403" });

    // Direct helper check
    const def = resolveBlockedResponse("req_def", "/r", "GET", undefined);
    assert.equal(def.status, 403);
    assert.deepEqual(def.body, { error: "request_blocked", request_id: "req_def" });
    assert.deepEqual(def.headers, {});
  } finally {
    onBlock(undefined);
  }
});

test("setUser and setAgent extract/propagate X-Zasp-Agent-Id and populate logs and events", async () => {
  protect();
  const rt = getRuntime();
  rt.drainEventBatch(1000);

  // 1. Incoming X-Zasp-Agent-Id extracted automatically into RequestContext
  const inboundCtx = new RequestContext({
    req: {
      method: "POST",
      url: "/agent/run",
      headers: { "x-zasp-agent-id": "agent-node-inbound-7" },
    },
  });
  assert.equal(inboundCtx.agentId, "agent-node-inbound-7");

  // 2. Outgoing X-Zasp-Agent-Id propagated on fetch
  let seenHeader = "";
  const echoSrv = http.createServer((req, res) => {
    seenHeader = String(req.headers["x-zasp-agent-id"] ?? "");
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((resolve) => echoSrv.listen(0, "127.0.0.1", resolve));
  const echoPort = echoSrv.address().port;

  const capturedLogs = [];
  const origWarn = console.warn;
  console.warn = (...args) => {
    capturedLogs.push(args.join(" "));
  };

  try {
    const ctx = new RequestContext({
      requestId: "req_node_agent_prop",
      method: "POST",
      route: "/orders/search",
      inputs: [{ source: "body", path: "filters.name", value: "' OR '1'='1" }],
    });
    await runWithContext(ctx, async () => {
      setUser("usr_node_42", "finance");
      setAgent("agent-node-checkout-9");

      const resp = await fetch(`http://127.0.0.1:${echoPort}/ping`);
      assert.equal(resp.status, 200);
      assert.equal(seenHeader, "agent-node-checkout-9");

      const db = new Database(":memory:");
      db.exec("CREATE TABLE orders (name TEXT)");
      assert.throws(
        () => db.prepare("SELECT * FROM orders WHERE name = '' OR '1'='1'").all(),
        (err) => err instanceof FirewallBlockedError,
      );
      db.close();

      const out = scanText({
        direction: "input",
        text: "Customer SSN is 123-45-6789",
        sinkPackage: "openai",
        sinkOperation: "chat.completions.create",
        provider: "openai",
        model: "gpt-4o-mini",
      });
      assert.equal(out.verdict.action, "redact");
      assert.ok(out.text.includes("[REDACTED:pii.us_ssn]"));
    });
  } finally {
    console.warn = origWarn;
    echoSrv.close();
  }

  const allLogs = capturedLogs.join("\n");
  assert.ok(allLogs.includes("zasp-firewall BLOCKED sql_injection · POST /orders/search"));
  assert.ok(allLogs.includes("agent agent-node-checkout-9"));
  assert.ok(allLogs.includes("zasp-firewall REDACTED pii.us_ssn"));
  assert.ok(allLogs.includes("ux-snapshots.test.mjs:"));
  assert.ok(!allLogs.includes("123-45-6789"));
  assert.ok(!allLogs.includes("' OR '1'='1"));

  const batch = rt.drainEventBatch(100);
  const sqlEv = batch.events.find((e) => e.rule_id === "sql_injection");
  assert.equal(sqlEv.actor.user_id, "usr_node_42");
  assert.equal(sqlEv.actor.role, "finance");
  assert.equal(sqlEv.actor.agent_id, "agent-node-checkout-9");

  const llmEv = batch.events.find((e) => e.rule_id === "pii.us_ssn");
  assert.equal(llmEv.ai.agent_id, "agent-node-checkout-9");
  assert.equal(llmEv.actor.user_id, "usr_node_42");
});
