import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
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
  setUser,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const STDIO_PEER = path.join(__dirname, "helpers", "mcp-stdio-peer.mjs");

function findPython() {
  for (const candidate of [
    path.join(REPO_ROOT, ".venv", "bin", "python"),
    path.join(REPO_ROOT, ".venv", "Scripts", "python.exe"),
  ]) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
}

async function startMockZasp(token) {
  const child = spawn(findPython(), ["-u", "-m", "tools.mock_zasp", "--port", "0", "--token", token], {
    cwd: REPO_ROOT,
    env: { ...process.env, PYTHONPATH: REPO_ROOT },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let errBuf = "";
  child.stderr.on("data", (chunk) => {
    errBuf += chunk.toString("utf8");
  });

  const killChild = () =>
    new Promise((resolve) => {
      if (child.exitCode !== null) {
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
        return;
      }
      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // already exited
        }
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
      }, 2000);
      killTimer.unref?.();
      child.once("exit", () => {
        clearTimeout(killTimer);
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
      });
      try {
        child.kill("SIGTERM");
      } catch {
        clearTimeout(killTimer);
        resolve();
      }
    });

  let url;
  try {
    url = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(
        () => reject(new Error(`mock_zasp startup timeout (stdout=${buf}, stderr=${errBuf})`)),
        20_000,
      );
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
        reject(new Error(`mock_zasp exited early: ${code} (stderr=${errBuf})`));
      });
    });
  } catch (err) {
    await killChild();
    throw err;
  }

  return {
    url,
    close: killChild,
  };
}

test("Node MCP discovery reports stdio basename, HTTP host, and tools to mock_zasp with zero canary leaks", async () => {
  protect();
  hookMcpClientModule({ Client });

  const runtime = getRuntime();
  runtime.discovery.reset();
  runtime.resetCircuitBreaker();
  runtime.drainEventBatch(100);
  runtime.stopReporter();

  const httpServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const parsedBody = rawBody ? JSON.parse(rawBody) : undefined;

    const mcpServer = new McpServer({ name: "node-discovery-http-peer", version: "0.1.0" });
    mcpServer.registerTool(
      "read_doc",
      { description: "Read a document.", inputSchema: { doc_id: z.string() } },
      async ({ doc_id }) => ({ content: [{ type: "text", text: `doc:${doc_id}` }] }),
    );
    mcpServer.registerTool(
      "exec_shell",
      { description: "Execute shell command.", inputSchema: { cmd: z.string() } },
      async ({ cmd }) => ({ content: [{ type: "text", text: `ran:${cmd}` }] }),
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
  const httpIdentity = `127.0.0.1:${addr.port}`;
  const stdioIdentity = path.basename(process.execPath);

  const token = "zasp_live_mcp_discovery_node_token_112233";
  const mockZasp = await startMockZasp(token);
  const apiCanary = "sk-zasp-canary-secret-token-9876543210";
  const promptCanary = "ZASP_CANARY_PROMPT_SECRET_DO_NOT_LEAK";
  const ssnCanary = "123-45-6789";

  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevSvc = process.env.ZASP_SERVICE;

  const stdioClient = new Client({ name: "zasp-disc-stdio", version: "0.1.0" });
  const httpClient = new Client({ name: "zasp-disc-http", version: "0.1.0" });

  try {
    process.env.ZASP_URL = mockZasp.url;
    process.env.ZASP_TOKEN = token;
    process.env.ZASP_SERVICE = "mcp-discovery-node";
    runtime.reloadEnvConfig();
    runtime.swapConfigJson(
      JSON.stringify({
        schema: "zasp.firewall.config/v1",
        version: 20,
        enabled: true,
        default_mode: "block",
        rules: {},
        mcp: {
          registry: [
            { identity: stdioIdentity, status: "approved" },
            { identity: httpIdentity, status: "approved" },
          ],
          unapproved_servers: "refuse",
          denied_tool_risks: ["execute"],
          roles: { analyst: { allow_tools: ["*:read_*"] } },
        },
      }),
    );

    const stdioTransport = new StdioClientTransport({
      command: process.execPath,
      args: [STDIO_PEER, "--api-key", apiCanary, "--prompt", promptCanary],
      env: {
        ...process.env,
        MCP_API_SECRET: apiCanary,
        MCP_USER_SSN: ssnCanary,
      },
    });
    await stdioClient.connect(stdioTransport);

    const httpTransport = new StreamableHTTPClientTransport(
      new URL(`http://${httpIdentity}/mcp?token=${apiCanary}`),
    );
    await httpClient.connect(httpTransport);

    await runWithContext({ method: "POST", route: "/agent/discover" }, async () => {
      setUser("usr_analyst", "analyst");
      await stdioClient.listTools();
      await stdioClient.callTool({ name: "read_note", arguments: { topic: promptCanary } });
      await stdioClient.callTool({
        name: "exec_shell",
        arguments: { command: `echo ${apiCanary} ${ssnCanary}` },
      });

      await httpClient.listTools();
      await httpClient.callTool({ name: "read_doc", arguments: { doc_id: "42" } });
      await httpClient.callTool({ name: "exec_shell", arguments: { cmd: `id ${promptCanary}` } });
    });

    assert.equal(await runtime.flushReporter(), true);
    assert.equal(await runtime.flushInventory(), true);

    const stateResp = await fetch(`${mockZasp.url}/_mock/state`);
    assert.equal(stateResp.status, 200);
    const state = await stateResp.json();
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
    assert.ok(state.inventories_count >= 1);
    assert.ok(state.events_count >= 2);

    const inv = state.inventories[state.inventories.length - 1];
    assert.equal(inv.schema, "zasp.firewall.inventory/v1");
    assert.equal(inv.service, "mcp-discovery-node");

    const byKey = new Map(inv.mcp_servers.map((s) => [`${s.identity}|${s.transport}`, s]));
    const stdioEntry = byKey.get(`${stdioIdentity}|stdio`);
    const httpEntry = byKey.get(`${httpIdentity}|streamable_http`);
    assert.ok(stdioEntry, "missing stdio server entry in inventory");
    assert.ok(httpEntry, "missing http server entry in inventory");

    assert.ok(stdioEntry.tools.includes("read_note"));
    assert.ok(stdioEntry.tools.includes("exec_shell"));
    assert.ok(stdioEntry.tools.includes("delete_note"));
    assert.equal("args" in stdioEntry, false);
    assert.equal("arguments" in stdioEntry, false);
    assert.equal("env" in stdioEntry, false);

    assert.ok(httpEntry.tools.includes("read_doc"));
    assert.ok(httpEntry.tools.includes("exec_shell"));
    assert.equal("args" in httpEntry, false);
    assert.equal("arguments" in httpEntry, false);
    assert.equal("env" in httpEntry, false);

    const wireBlob = JSON.stringify({ inventories: state.inventories, events: state.events });
    for (const secret of [apiCanary, promptCanary, ssnCanary, "--api-key", "MCP_API_SECRET"]) {
      assert.equal(wireBlob.includes(secret), false, `secret leaked: ${secret}`);
    }
  } finally {
    await stdioClient.close().catch(() => {});
    await httpClient.close().catch(() => {});
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(resolve));
    runtime.stopReporter();
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevSvc === undefined) delete process.env.ZASP_SERVICE;
    else process.env.ZASP_SERVICE = prevSvc;
    runtime.reloadEnvConfig();
    await mockZasp.close();
  }
});
