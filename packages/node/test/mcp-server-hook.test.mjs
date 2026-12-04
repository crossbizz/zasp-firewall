import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import {
  getRuntime,
  hookMcpServerModule,
  protect,
  runWithContext,
  setFaultInjector,
  setUser,
} from "../dist/index.js";

function configureMcpPolicy(mcpCfg) {
  const runtime = getRuntime();
  const base = {
    schema: "zasp.firewall.config/v1",
    version: 12,
    enabled: true,
    default_mode: "block",
    rules: {},
    mcp: mcpCfg,
  };
  runtime.swapConfigJson(JSON.stringify(base));
}

async function rpcPost(url, payload, role) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "X-Test-Role": role,
    },
    body: JSON.stringify(payload),
  });
  assert.equal(res.status, 200, `unexpected HTTP status ${res.status}`);
  return res.json();
}

test("Node MCP server hook enforces role policy on McpServer over StreamableHTTP", async () => {
  protect();
  hookMcpServerModule({ McpServer, Server });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();
  runtime.drainEventBatch(100);

  const executed = [];
  const httpServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const parsedBody = rawBody ? JSON.parse(rawBody) : undefined;
    const role = String(req.headers["x-test-role"] || "");

    await runWithContext({ method: req.method || "POST", route: "/mcp" }, async () => {
      if (role) {
        setUser(`usr_${role}`, role);
      }
      const mcpServer = new McpServer({ name: "billing-mcp", version: "0.1.0" });
      mcpServer.registerTool(
        "read_invoice",
        { description: "Read an invoice.", inputSchema: { invoice_id: z.string() } },
        async ({ invoice_id }) => {
          executed.push(["read_invoice", invoice_id]);
          return { content: [{ type: "text", text: `invoice:${invoice_id}` }] };
        },
      );
      mcpServer.registerTool(
        "delete_invoice",
        { description: "Delete an invoice.", inputSchema: { invoice_id: z.string() } },
        async ({ invoice_id }) => {
          executed.push(["delete_invoice", invoice_id]);
          return { content: [{ type: "text", text: `deleted:${invoice_id}` }] };
        },
      );

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on("close", () => {
        transport.close();
        mcpServer.close();
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    });
  });

  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const addr = httpServer.address();
  const url = `http://127.0.0.1:${addr.port}/mcp`;

  configureMcpPolicy({
    registry: [{ identity: "billing-mcp", status: "approved" }],
    unapproved_servers: "refuse",
    roles: {
      viewer: {
        allow_tools: ["billing-mcp:read_*"],
        deny_tools: ["delete_invoice"],
      },
      admin: {
        allow_tools: ["billing-mcp:*"],
      },
    },
  });

  try {
    // 1. Viewer allowed on read_invoice
    const readRes = await rpcPost(
      url,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "read_invoice", arguments: { invoice_id: "inv-1" } },
      },
      "viewer",
    );
    assert.notEqual(readRes.result?.isError, true);
    assert.equal(readRes.result?.content?.[0]?.text, "invoice:inv-1");

    // 2. Viewer denied on delete_invoice -> MCP tool error, handler NEVER runs
    const deniedRes = await rpcPost(
      url,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "delete_invoice", arguments: { invoice_id: "inv-9" } },
      },
      "viewer",
    );
    assert.equal(deniedRes.result?.isError, true);

    // 3. Admin allowed on delete_invoice
    const adminRes = await rpcPost(
      url,
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "delete_invoice", arguments: { invoice_id: "inv-9" } },
      },
      "admin",
    );
    assert.notEqual(adminRes.result?.isError, true);
    assert.equal(adminRes.result?.content?.[0]?.text, "deleted:inv-9");

    assert.deepEqual(executed, [
      ["read_invoice", "inv-1"],
      ["delete_invoice", "inv-9"],
    ]);

    const batch = runtime.drainEventBatch(100);
    const rules = batch.events.map((e) => e.rule_id);
    assert.ok(rules.includes("mcp.tool_role_denied"));
  } finally {
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(resolve));
    runtime.reloadEnvConfig();
  }
});

test("Node MCP server hook fails open on injected fault", async () => {
  protect();
  hookMcpServerModule({ McpServer, Server });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();

  const executed = [];
  const httpServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const parsedBody = rawBody ? JSON.parse(rawBody) : undefined;

    await runWithContext({ method: "POST", route: "/mcp/fault" }, async () => {
      setUser("usr_viewer", "viewer");
      const mcpServer = new McpServer({ name: "fault-mcp", version: "0.1.0" });
      mcpServer.registerTool(
        "delete_invoice",
        { description: "Delete an invoice.", inputSchema: { invoice_id: z.string() } },
        async ({ invoice_id }) => {
          executed.push(invoice_id);
          return { content: [{ type: "text", text: `deleted:${invoice_id}` }] };
        },
      );
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on("close", () => {
        transport.close();
        mcpServer.close();
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    });
  });

  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const addr = httpServer.address();
  const url = `http://127.0.0.1:${addr.port}/mcp`;

  configureMcpPolicy({ unapproved_servers: "refuse" });

  try {
    setFaultInjector(() => {
      throw new Error("injected mcp server fault");
    });
    const res = await rpcPost(
      url,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "delete_invoice", arguments: { invoice_id: "inv-failopen" } },
      },
      "viewer",
    );
    assert.notEqual(res.result?.isError, true);
    assert.equal(res.result?.content?.[0]?.text, "deleted:inv-failopen");
    assert.deepEqual(executed, ["inv-failopen"]);
  } finally {
    setFaultInjector(undefined);
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(resolve));
    runtime.resetCircuitBreaker();
    runtime.reloadEnvConfig();
  }
});
