import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import {
  getRuntime,
  hookMcpClientModule,
  protect,
  runWithContext,
  setFaultInjector,
  setUser,
} from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STDIO_PEER = path.join(HERE, "helpers", "mcp-stdio-peer.mjs");

function configureMcpPolicy(mcpCfg) {
  const runtime = getRuntime();
  const base = {
    schema: "zasp.firewall.config/v1",
    version: 10,
    enabled: true,
    default_mode: "block",
    rules: {},
    mcp: mcpCfg,
  };
  runtime.swapConfigJson(JSON.stringify(base));
}

test("Node MCP client blocks denied tools and allows permitted tools over stdio transport", async () => {
  protect();
  hookMcpClientModule({ Client });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();
  runtime.drainEventBatch(100);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-mcp-node-stdio-"));
  const logFile = path.join(tmpDir, "calls.jsonl");
  const stdioIdentity = path.basename(process.execPath);

  configureMcpPolicy({
    registry: [{ identity: stdioIdentity, status: "approved" }],
    unapproved_servers: "refuse",
    denied_tool_risks: ["execute"],
    roles: {
      viewer: {
        allow_tools: [`${stdioIdentity}:read_*`],
        deny_tools: ["delete_note"],
      },
    },
  });

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [STDIO_PEER],
    env: { ...process.env, ZASP_TEST_MCP_LOG_FILE: logFile },
  });
  const client = new Client({ name: "zasp-test-client", version: "0.1.0" });

  try {
    await client.connect(transport);
    await runWithContext({ method: "POST", route: "/agent/stdio" }, async () => {
      setUser("usr_viewer", "viewer");

      const okRes = await client.callTool({
        name: "read_note",
        arguments: { topic: "roadmap" },
      });
      assert.notEqual(okRes.isError, true);
      assert.equal(okRes.content[0]?.text, "note:roadmap");

      const blockedExec = await client.callTool({
        name: "exec_shell",
        arguments: { command: "id" },
      });
      assert.equal(blockedExec.isError, true);

      const blockedRole = await client.callTool({
        name: "delete_note",
        arguments: { note_id: "n-1" },
      });
      assert.equal(blockedRole.isError, true);
    });

    const executed = fs
      .readFileSync(logFile, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line).tool);
    assert.deepEqual(executed, ["read_note"]);

    const batch = runtime.drainEventBatch(100);
    const rules = batch.events.map((e) => e.rule_id);
    assert.ok(rules.includes("mcp.tool_risk_denied"));
    assert.ok(rules.includes("mcp.tool_role_denied"));
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    runtime.reloadEnvConfig();
  }
});

test("Node MCP client blocks denied tools and allows permitted tools over StreamableHTTP transport", async () => {
  protect();
  hookMcpClientModule({ Client });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();
  runtime.drainEventBatch(100);

  const calledTools = [];
  const httpServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const parsedBody = rawBody ? JSON.parse(rawBody) : undefined;

    const mcpServer = new McpServer({ name: "node-http-peer", version: "0.1.0" });
    mcpServer.registerTool(
      "read_doc",
      { description: "Read a document by ID.", inputSchema: { doc_id: z.string() } },
      async ({ doc_id }) => {
        calledTools.push("read_doc");
        return { content: [{ type: "text", text: `doc:${doc_id}` }] };
      },
    );
    mcpServer.registerTool(
      "exec_shell",
      { description: "Execute a shell command.", inputSchema: { cmd: z.string() } },
      async ({ cmd }) => {
        calledTools.push("exec_shell");
        return { content: [{ type: "text", text: `ran:${cmd}` }] };
      },
    );

    const serverTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    res.on("close", () => {
      serverTransport.close();
      mcpServer.close();
    });
    await mcpServer.connect(serverTransport);
    await serverTransport.handleRequest(req, res, parsedBody);
  });

  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const addr = httpServer.address();
  const hostIdentity = `127.0.0.1:${addr.port}`;

  configureMcpPolicy({
    registry: [{ identity: hostIdentity, status: "approved" }],
    unapproved_servers: "refuse",
    denied_tool_risks: ["execute"],
    roles: {
      analyst: { allow_tools: [`${hostIdentity}:read_*`] },
    },
  });

  const transport = new StreamableHTTPClientTransport(
    new URL(`http://${hostIdentity}/mcp`),
  );
  const client = new Client({ name: "zasp-http-client", version: "0.1.0" });

  try {
    await client.connect(transport);
    await runWithContext({ method: "POST", route: "/agent/http" }, async () => {
      setUser("usr_analyst", "analyst");

      const okRes = await client.callTool({
        name: "read_doc",
        arguments: { doc_id: "42" },
      });
      assert.notEqual(okRes.isError, true);
      assert.equal(okRes.content[0]?.text, "doc:42");

      const blockedRes = await client.callTool({
        name: "exec_shell",
        arguments: { cmd: "whoami" },
      });
      assert.equal(blockedRes.isError, true);
    });
    assert.deepEqual(calledTools, ["read_doc"]);
  } finally {
    await client.close();
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(resolve));
    runtime.reloadEnvConfig();
  }
});

test("Node MCP client fails open on injected fault", async () => {
  protect();
  hookMcpClientModule({ Client });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();

  configureMcpPolicy({ unapproved_servers: "refuse" });

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [STDIO_PEER],
  });
  const client = new Client({ name: "zasp-fault-client", version: "0.1.0" });

  try {
    await client.connect(transport);
    setFaultInjector(() => {
      throw new Error("injected mcp client fault");
    });
    const res = await runWithContext(
      { method: "POST", route: "/agent/fault" },
      async () => {
        setUser("usr_guest", "guest");
        return client.callTool({
          name: "read_note",
          arguments: { topic: "failopen" },
        });
      },
    );
    assert.notEqual(res.isError, true);
    assert.equal(res.content[0]?.text, "note:failopen");
  } finally {
    setFaultInjector(undefined);
    await client.close();
    runtime.resetCircuitBreaker();
    runtime.reloadEnvConfig();
  }
});
