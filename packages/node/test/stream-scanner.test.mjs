import assert from "node:assert/strict";
import test from "node:test";
import { WasmCoreEngine } from "../dist/wasm.js";

function streamText(engine, text, chunkSize) {
  const scanner = engine.createStreamScanner("output");
  try {
    let out = "";
    let blocked = false;
    let ruleId;
    for (let i = 0; i < text.length; i += chunkSize) {
      const res = scanner.pushChunk(text.slice(i, i + chunkSize));
      out += res.output;
      if (res.rule_id && !ruleId) {
        ruleId = res.rule_id;
      }
      if (res.action === "block") {
        blocked = true;
        ruleId = res.rule_id;
        break;
      }
    }
    if (!blocked) {
      const fin = scanner.finish();
      out += fin.output;
      if (fin.rule_id && !ruleId) {
        ruleId = fin.rule_id;
      }
      if (fin.action === "block") {
        blocked = true;
        ruleId = fin.rule_id;
      }
    }
    return { out, blocked, ruleId };
  } finally {
    scanner.free();
  }
}

test("Node WASM StreamScanner redacts split secrets identically to non-streamed scanText", () => {
  const engine = new WasmCoreEngine();
  try {
    const payload =
      "Response with SSN 123-45-6789, Visa 4111-1111-1111-1111, " +
      "and token sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz plus safe order 4111-1111-1111-1112.";
    const full = engine.scanText({ direction: "output", text: payload });
    assert.equal(full.action, "redact");
    assert.ok(full.redacted_text);

    for (const width of [1, 2, 3, 7, 13]) {
      const res = streamText(engine, payload, width);
      assert.equal(res.blocked, false);
      assert.equal(res.out, full.redacted_text);
    }

    for (let idx = 1; idx < payload.length; idx += 1) {
      const scanner = engine.createStreamScanner("output");
      try {
        const r1 = scanner.pushChunk(payload.slice(0, idx));
        const r2 = scanner.pushChunk(payload.slice(idx));
        const r3 = scanner.finish();
        assert.equal(r1.output + r2.output + r3.output, full.redacted_text);
      } finally {
        scanner.free();
      }
    }
  } finally {
    engine.free();
  }
});

test("Node WASM StreamScanner blocks split AWS key across chunk boundaries", () => {
  const engine = new WasmCoreEngine();
  try {
    const res = streamText(engine, "Export key AKIAIOSFODNN7EXAMPLE now.", 2);
    assert.equal(res.blocked, true);
    assert.equal(res.ruleId, "secret.aws_access_key");
  } finally {
    engine.free();
  }
});
