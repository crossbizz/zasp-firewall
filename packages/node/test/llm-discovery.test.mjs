import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import {
  getRuntime,
  hookAnthropicModule,
  hookOpenAIModule,
  protect,
} from "../dist/index.js";
import { startStubLlmServer } from "./helpers/stub-llm-server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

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

test("Node discovery records OpenAI & Anthropic provider/model and flushes schema-valid inventory to mock_zasp", async () => {
  protect();
  hookOpenAIModule(OpenAI);
  hookAnthropicModule(Anthropic);

  const runtime = getRuntime();
  runtime.discovery.reset();
  runtime.stopReporter();

  const token = "zasp_live_node_discovery_token_987654";
  const mockZasp = await startMockZasp(token);
  const stub = await startStubLlmServer();

  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  const prevSvc = process.env.ZASP_SERVICE;
  try {
    process.env.ZASP_URL = mockZasp.url;
    process.env.ZASP_TOKEN = token;
    process.env.ZASP_SERVICE = "ai-checkout-node";
    runtime.reloadEnvConfig();

    const promptCanary = "ZASP_CANARY_PROMPT_SECRET_DO_NOT_LEAK";
    const apiCanary = "sk-zasp-canary-secret-token-9876543210";

    const oa = new OpenAI({ apiKey: "test-key", baseURL: stub.openaiBaseUrl, maxRetries: 0 });
    await oa.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: `Hi ${promptCanary} ${apiCanary}` }],
    });
    await oa.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "Second benign message" }],
    });
    await oa.responses.create({
      model: "gpt-4.1-mini",
      input: "Benign responses prompt",
    });

    const ant = new Anthropic({ apiKey: "test-key", baseURL: stub.baseUrl, maxRetries: 0 });
    await ant.messages.create({
      model: "claude-3-5-sonnet-20241022",
      max_tokens: 64,
      messages: [{ role: "user", content: `Check ${promptCanary}` }],
    });
    const stream = ant.messages.stream({
      model: "claude-3-5-haiku-20241022",
      max_tokens: 64,
      messages: [{ role: "user", content: "Stream test" }],
    });
    await stream.finalText();

    const flushed = await runtime.flushInventory();
    assert.equal(flushed, true);

    const stateResp = await fetch(`${mockZasp.url}/_mock/state`, {
      headers: { Connection: "close" },
    });
    assert.equal(stateResp.status, 200);
    const state = await stateResp.json();
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
    assert.ok(state.inventories_count >= 1);

    const inv = state.inventories[state.inventories.length - 1];
    assert.equal(inv.schema, "zasp.firewall.inventory/v1");
    assert.equal(inv.service, "ai-checkout-node");
    assert.deepEqual(inv.mcp_servers, []);

    const byKey = new Map(inv.models.map((m) => [`${m.provider}:${m.model}`, m]));
    assert.equal(byKey.get("openai:gpt-4o-mini")?.call_count, 2);
    assert.equal(byKey.get("openai:gpt-4.1-mini")?.call_count, 1);
    assert.equal(byKey.get("anthropic:claude-3-5-sonnet-20241022")?.call_count, 1);
    assert.equal(byKey.get("anthropic:claude-3-5-haiku-20241022")?.call_count, 1);

    const serialized = JSON.stringify(inv);
    assert.equal(serialized.includes(promptCanary), false);
    assert.equal(serialized.includes(apiCanary), false);
    assert.equal(serialized.includes("test-key"), false);
  } finally {
    runtime.stopReporter();
    if (prevUrl === undefined) delete process.env.ZASP_URL;
    else process.env.ZASP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.ZASP_TOKEN;
    else process.env.ZASP_TOKEN = prevTok;
    if (prevSvc === undefined) delete process.env.ZASP_SERVICE;
    else process.env.ZASP_SERVICE = prevSvc;
    runtime.reloadEnvConfig();
    await stub.close();
    await mockZasp.close();
  }
});

test("Node discovery tracks models locally with zero network when Zasp is unconfigured", async () => {
  protect();
  hookOpenAIModule(OpenAI);

  const runtime = getRuntime();
  runtime.discovery.reset();
  runtime.stopReporter();

  const prevUrl = process.env.ZASP_URL;
  const prevTok = process.env.ZASP_TOKEN;
  delete process.env.ZASP_URL;
  delete process.env.ZASP_TOKEN;
  runtime.reloadEnvConfig();

  const stub = await startStubLlmServer();
  try {
    const oa = new OpenAI({ apiKey: "test-key", baseURL: stub.openaiBaseUrl, maxRetries: 0 });
    await oa.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "Offline discovery check" }],
    });
    const models = runtime.getDiscoveredModels();
    assert.ok(models.some((m) => m.provider === "openai" && m.model === "gpt-4o-mini"));
    assert.equal(await runtime.flushInventory(), false);
  } finally {
    if (prevUrl !== undefined) process.env.ZASP_URL = prevUrl;
    if (prevTok !== undefined) process.env.ZASP_TOKEN = prevTok;
    runtime.reloadEnvConfig();
    await stub.close();
  }
});
