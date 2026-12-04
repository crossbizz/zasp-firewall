import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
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
    version: 11,
    enabled: true,
    default_mode: "block",
    rules: {},
    mcp: mcpCfg,
  };
  runtime.swapConfigJson(JSON.stringify(base));
}

test("Node MCP client listTools filters role-denied, risk-denied, and poisoned tools", async () => {
  protect();
  hookMcpClientModule({ Client });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();
  runtime.drainEventBatch(100);

  const stdioIdentity = path.basename(process.execPath);
  configureMcpPolicy({
    registry: [{ identity: stdioIdentity, status: "approved" }],
    unapproved_servers: "refuse",
    denied_tool_risks: ["execute"],
    roles: {
      viewer: {
        allow_tools: [`${stdioIdentity}:read_*`, `${stdioIdentity}:poisoned_helper`],
        deny_tools: ["delete_note"],
      },
    },
  });

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [STDIO_PEER],
  });
  const client = new Client({ name: "zasp-list-client", version: "0.1.0" });

  try {
    await client.connect(transport);
    const names = await runWithContext({ method: "POST", route: "/agent/list" }, async () => {
      setUser("usr_viewer", "viewer");
      const listed = await client.listTools();
      return listed.tools.map((t) => t.name);
    });

    assert.deepEqual(names, ["read_note"]);

    const batch = runtime.drainEventBatch(100);
    const rules = new Set(batch.events.map((e) => e.rule_id));
    assert.ok(rules.has("mcp.tool_description_poisoned"));
    assert.ok(rules.has("mcp.tool_role_denied"));
    assert.ok(rules.has("mcp.tool_risk_denied"));

    const serialized = JSON.stringify(batch.events);
    assert.ok(!serialized.includes("id_rsa"));
    assert.ok(!serialized.includes("aws/credentials"));
    assert.ok(!serialized.includes("<IMPORTANT>"));
  } finally {
    await client.close();
    runtime.reloadEnvConfig();
  }
});

test("Node MCP client listTools fails open on injected fault", async () => {
  protect();
  hookMcpClientModule({ Client });
  const runtime = getRuntime();
  runtime.resetCircuitBreaker();

  configureMcpPolicy({ unapproved_servers: "refuse" });

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [STDIO_PEER],
  });
  const client = new Client({ name: "zasp-list-fault-client", version: "0.1.0" });

  try {
    await client.connect(transport);
    setFaultInjector(() => {
      throw new Error("injected listTools fault");
    });
    const names = await runWithContext({ method: "POST", route: "/agent/list-fault" }, async () => {
      setUser("usr_viewer", "viewer");
      const listed = await client.listTools();
      return listed.tools.map((t) => t.name);
    });
    assert.ok(names.includes("read_note"));
    assert.ok(names.includes("delete_note"));
    assert.ok(names.includes("poisoned_helper"));
    assert.ok(names.length >= 5);
  } finally {
    setFaultInjector(undefined);
    await client.close();
    runtime.resetCircuitBreaker();
    runtime.reloadEnvConfig();
  }
});
