import assert from "node:assert/strict";
import test from "node:test";
import OpenAI from "openai";
import {
  FirewallBlockedError,
  getRuntime,
  hookOpenAIModule,
  protect,
  setFaultInjector,
} from "../dist/index.js";
import { startStubLlmServer } from "./helpers/stub-llm-server.mjs";

const RAW_SSN = "123-45-6789";
const RAW_API_KEY = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz";
const RAW_AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

test("OpenAI hook redacts outbound/inbound, blocks before network, and streams Chat + Responses API", async () => {
  protect();
  hookOpenAIModule(OpenAI);

  const stub = await startStubLlmServer();
  try {
    const client = new OpenAI({
      apiKey: "test-key",
      baseURL: stub.openaiBaseUrl,
      maxRetries: 0,
    });

    // 1. Chat completions non-streaming: outbound redacted before stub server, inbound redacted.
    stub.state.reset(`Echo token ${RAW_API_KEY} back.`);
    const completion = await client.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: `My SSN is ${RAW_SSN}.` }],
    });
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(stub.state.requests[0].raw.includes("[REDACTED:pii.us_ssn]"), true);
    assert.equal(
      completion.choices[0].message.content,
      "Echo token [REDACTED:secret.generic_api_key] back.",
    );

    // 2. Block-mode secret throws FirewallBlockedError with 0 network requests!
    stub.state.reset();
    await assert.rejects(
      async () => {
        await client.chat.completions.create({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: `Deploy ${RAW_AWS_KEY}` }],
        });
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "secret.aws_access_key",
    );
    assert.equal(stub.state.requests.length, 0);

    // 3. Streaming Chat Completions: secret split across 3-char SSE chunks is redacted!
    stub.state.reset(`Streamed SSN ${RAW_SSN} end.`, 3);
    const chatStream = await client.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: `Check ${RAW_SSN}` }],
      stream: true,
    });
    let chatOut = "";
    for await (const chunk of chatStream) {
      chatOut += chunk.choices?.[0]?.delta?.content ?? "";
    }
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(chatOut, "Streamed SSN [REDACTED:pii.us_ssn] end.");

    // 4. Responses API non-stream + stream + block!
    stub.state.reset(`Resp token ${RAW_API_KEY} ok.`);
    const resp = await client.responses.create({
      model: "gpt-4o-mini",
      input: `Verify SSN ${RAW_SSN}`,
    });
    assert.equal(stub.state.requests.length, 1);
    assert.equal(stub.state.requests[0].raw.includes(RAW_SSN), false);
    assert.equal(stub.state.requests[0].raw.includes("[REDACTED:pii.us_ssn]"), true);
    assert.equal(resp.output_text, "Resp token [REDACTED:secret.generic_api_key] ok.");

    stub.state.reset(`Stream resp ${RAW_SSN} ok.`, 4);
    const respStream = await client.responses.create({
      model: "gpt-4o-mini",
      input: `Verify ${RAW_SSN}`,
      stream: true,
    });
    let respDeltaOut = "";
    let respDoneText = "";
    for await (const ev of respStream) {
      if (ev.type === "response.output_text.delta") {
        respDeltaOut += ev.delta;
      } else if (ev.type === "response.output_text.done") {
        respDoneText = ev.text;
      }
    }
    assert.equal(respDeltaOut, "Stream resp [REDACTED:pii.us_ssn] ok.");
    assert.equal(respDoneText, "Stream resp [REDACTED:pii.us_ssn] ok.");

    stub.state.reset();
    await assert.rejects(
      async () => {
        await client.responses.create({
          model: "gpt-4o-mini",
          input: `Expose ${RAW_AWS_KEY}`,
        });
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "secret.aws_access_key",
    );
    assert.equal(stub.state.requests.length, 0);
  } finally {
    await stub.close();
  }
});

test("OpenAI hook allows benign calls untouched and fails open on injected fault", async () => {
  protect();
  hookOpenAIModule(OpenAI);

  const stub = await startStubLlmServer();
  try {
    const client = new OpenAI({
      apiKey: "test-key",
      baseURL: stub.openaiBaseUrl,
      maxRetries: 0,
    });

    stub.state.reset("Order 4111-1111-1111-1112 confirmed.");
    const benign = await client.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "Check order 4111-1111-1111-1112 status." }],
    });
    assert.equal(stub.state.requests.length, 1);
    assert.equal(
      stub.state.requests[0].body.messages[0].content,
      "Check order 4111-1111-1111-1112 status.",
    );
    assert.equal(benign.choices[0].message.content, "Order 4111-1111-1111-1112 confirmed.");

    setFaultInjector(() => {
      throw new Error("injected openai core fault");
    });
    try {
      stub.state.reset("Fail-open reply.");
      const res = await client.chat.completions.create({
        model: "gpt-4o-mini",
        messages: [{ role: "user", content: `Fail open ${RAW_AWS_KEY}` }],
      });
      assert.equal(stub.state.requests.length, 1);
      assert.equal(res.choices[0].message.content, "Fail-open reply.");
    } finally {
      setFaultInjector(undefined);
      getRuntime().resetCircuitBreaker("openai");
    }
  } finally {
    await stub.close();
  }
});
