import assert from "node:assert/strict";
import test from "node:test";
import Anthropic from "@anthropic-ai/sdk";
import {
  FirewallBlockedError,
  getRuntime,
  hookAnthropicModule,
  protect,
  setFaultInjector,
} from "../dist/index.js";
import { startStubLlmServer } from "./helpers/stub-llm-server.mjs";

const RAW_SSN = "123-45-6789";
const RAW_API_KEY = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz";
const RAW_AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

test("Anthropic hook redacts outbound/inbound, blocks before network, and streams messages", async () => {
  protect();
  hookAnthropicModule(Anthropic);

  const stub = await startStubLlmServer();
  try {
    const client = new Anthropic({
      apiKey: "test-key",
      baseURL: stub.baseUrl,
      maxRetries: 0,
    });

    // 1. Non-streaming messages.create: outbound redacted before stub server, inbound redacted.
    stub.state.reset(`Claude token ${RAW_API_KEY} done.`);
    const msg = await client.messages.create({
      model: "claude-3-5-sonnet-20241022",
      max_tokens: 128,
      system: `Customer SSN ${RAW_SSN}`,
      messages: [{ role: "user", content: `Check SSN ${RAW_SSN}` }],
    });
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(stub.state.requests[0].raw.includes("[REDACTED:pii.us_ssn]"), true);
    assert.equal(msg.content[0].text, "Claude token [REDACTED:secret.generic_api_key] done.");

    // 2. Block-mode secret throws FirewallBlockedError with 0 network requests!
    stub.state.reset();
    await assert.rejects(
      async () => {
        await client.messages.create({
          model: "claude-3-5-sonnet-20241022",
          max_tokens: 128,
          messages: [{ role: "user", content: `Use ${RAW_AWS_KEY}` }],
        });
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "secret.aws_access_key",
    );
    assert.equal(stub.state.requests.length, 0);

    // 3. Streaming messages.create({ stream: true }): secret split across 3-char SSE chunks redacted!
    stub.state.reset(`Anthropic delta ${RAW_SSN} end.`, 3);
    const rawStream = await client.messages.create({
      model: "claude-3-5-sonnet-20241022",
      max_tokens: 128,
      messages: [{ role: "user", content: `Verify ${RAW_SSN}` }],
      stream: true,
    });
    let deltaOut = "";
    for await (const ev of rawStream) {
      if (ev.type === "content_block_delta" && ev.delta?.type === "text_delta") {
        deltaOut += ev.delta.text;
      }
    }
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(deltaOut, "Anthropic delta [REDACTED:pii.us_ssn] end.");

    // 4. messages.stream(...) helper: finalText(), text events, and outbound block!
    stub.state.reset(`Helper stream ${RAW_SSN} ok.`, 4);
    const mstream = client.messages.stream({
      model: "claude-3-5-sonnet-20241022",
      max_tokens: 128,
      messages: [{ role: "user", content: `Stream SSN ${RAW_SSN}` }],
    });
    const finalText = await mstream.finalText();
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(finalText, "Helper stream [REDACTED:pii.us_ssn] ok.");

    stub.state.reset();
    assert.throws(
      () => {
        client.messages.stream({
          model: "claude-3-5-sonnet-20241022",
          max_tokens: 128,
          messages: [{ role: "user", content: `Secret ${RAW_AWS_KEY}` }],
        });
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "secret.aws_access_key",
    );
    assert.equal(stub.state.requests.length, 0);
  } finally {
    await stub.close();
  }
});

test("Anthropic hook allows benign calls untouched and fails open on injected fault", async () => {
  protect();
  hookAnthropicModule(Anthropic);

  const stub = await startStubLlmServer();
  try {
    const client = new Anthropic({
      apiKey: "test-key",
      baseURL: stub.baseUrl,
      maxRetries: 0,
    });

    stub.state.reset("Release 2.4.1 ships on Friday.");
    const benign = await client.messages.create({
      model: "claude-3-5-sonnet-20241022",
      max_tokens: 128,
      messages: [{ role: "user", content: "Summarize release 2.4.1 notes." }],
    });
    assert.equal(stub.state.requests.length, 1);
    assert.equal(
      stub.state.requests[0].body.messages[0].content,
      "Summarize release 2.4.1 notes.",
    );
    assert.equal(benign.content[0].text, "Release 2.4.1 ships on Friday.");

    setFaultInjector(() => {
      throw new Error("injected anthropic core fault");
    });
    try {
      stub.state.reset("Anthropic fail-open reply.");
      const res = await client.messages.create({
        model: "claude-3-5-sonnet-20241022",
        max_tokens: 128,
        messages: [{ role: "user", content: `Fail open ${RAW_AWS_KEY}` }],
      });
      assert.equal(stub.state.requests.length, 1);
      assert.equal(res.content[0].text, "Anthropic fail-open reply.");
    } finally {
      setFaultInjector(undefined);
      getRuntime().resetCircuitBreaker("@anthropic-ai/sdk");
    }
  } finally {
    await stub.close();
  }
});
