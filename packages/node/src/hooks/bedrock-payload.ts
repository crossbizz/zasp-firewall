import { scanText } from "../guardrail-scan.js";

const SINK_PKG = "@aws-sdk/client-bedrock-runtime";

function scanField(
  text: string,
  direction: "input" | "output" | "tool_result",
  sinkOperation: string,
  model?: string,
): string {
  return scanText({
    direction,
    text,
    sinkPackage: SINK_PKG,
    sinkOperation,
    provider: "bedrock",
    model,
  }).text;
}

function scanConverseBlocks(
  blocks: unknown[],
  direction: "input" | "output" | "tool_result",
  sinkOperation: string,
  model?: string,
): unknown[] {
  return blocks.map((raw) => {
    if (!raw || typeof raw !== "object") {
      return raw;
    }
    const block = { ...(raw as Record<string, unknown>) };
    if (typeof block.text === "string") {
      block.text = scanField(block.text, direction, sinkOperation, model);
    }
    if (block.toolResult && typeof block.toolResult === "object") {
      const tr = { ...(block.toolResult as Record<string, unknown>) };
      if (Array.isArray(tr.content)) {
        tr.content = scanConverseBlocks(
          tr.content,
          "tool_result",
          sinkOperation,
          model,
        );
      }
      block.toolResult = tr;
    }
    if (block.json !== undefined && block.json !== null && typeof block.json === "object") {
      const rawJson = JSON.stringify(block.json);
      const scanned = scanField(rawJson, direction, sinkOperation, model);
      if (scanned !== rawJson) {
        try {
          block.json = JSON.parse(scanned);
        } catch {
          block.json = { redacted: scanned };
        }
      }
    }
    if (block.guardContent && typeof block.guardContent === "object") {
      const gc = { ...(block.guardContent as Record<string, unknown>) };
      if (gc.text && typeof gc.text === "object") {
        const gt = { ...(gc.text as Record<string, unknown>) };
        if (typeof gt.text === "string") {
          gt.text = scanField(gt.text, direction, sinkOperation, model);
        }
        gc.text = gt;
      }
      block.guardContent = gc;
    }
    return block;
  });
}

export function scanConverseInput(
  input: Record<string, unknown>,
  sinkOperation: string,
  model?: string,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...input };
  if (Array.isArray(out.system)) {
    out.system = scanConverseBlocks(out.system, "input", sinkOperation, model);
  }
  if (Array.isArray(out.messages)) {
    out.messages = out.messages.map((msg) => {
      if (!msg || typeof msg !== "object") {
        return msg;
      }
      const m = { ...(msg as Record<string, unknown>) };
      if (Array.isArray(m.content)) {
        m.content = scanConverseBlocks(m.content, "input", sinkOperation, model);
      }
      return m;
    });
  }
  return out;
}

export function redactConverseOutput(
  output: unknown,
  model?: string,
): unknown {
  if (!output || typeof output !== "object") {
    return output;
  }
  const obj = output as Record<string, unknown>;
  const outBlock = obj.output as Record<string, unknown> | undefined;
  const msg = outBlock?.message as Record<string, unknown> | undefined;
  if (msg && Array.isArray(msg.content)) {
    msg.content = scanConverseBlocks(
      msg.content,
      "output",
      "converse.response",
      model,
    );
  }
  return output;
}

function scanModelMessages(
  messages: unknown[],
  sinkOperation: string,
  model?: string,
): unknown[] {
  return messages.map((raw) => {
    if (!raw || typeof raw !== "object") {
      return raw;
    }
    const m = { ...(raw as Record<string, unknown>) };
    const role = String(m.role ?? "").toLowerCase();
    const msgDir: "input" | "tool_result" =
      role === "tool" || role === "function" ? "tool_result" : "input";

    if (typeof m.content === "string") {
      m.content = scanField(m.content, msgDir, sinkOperation, model);
    } else if (Array.isArray(m.content)) {
      m.content = m.content.map((part) => {
        if (!part || typeof part !== "object") {
          return part;
        }
        const p = { ...(part as Record<string, unknown>) };
        const pType = String(p.type ?? "").toLowerCase();
        const partDir: "input" | "tool_result" =
          pType === "tool_result" || pType === "document" ? "tool_result" : msgDir;
        if (typeof p.text === "string") {
          p.text = scanField(p.text, partDir, sinkOperation, model);
        }
        if (typeof p.content === "string") {
          p.content = scanField(p.content, partDir, sinkOperation, model);
        } else if (Array.isArray(p.content)) {
          p.content = scanConverseBlocks(p.content, partDir, sinkOperation, model);
        }
        return p;
      });
    }
    return m;
  });
}

function decodeBody(body: unknown): { text: string; kind: "string" | "uint8" } | undefined {
  if (typeof body === "string") {
    return { text: body, kind: "string" };
  }
  if (body instanceof Uint8Array) {
    return { text: new TextDecoder().decode(body), kind: "uint8" };
  }
  return undefined;
}

export function scanInvokeInput(
  input: Record<string, unknown>,
  sinkOperation: string,
  model?: string,
): Record<string, unknown> {
  const decoded = decodeBody(input.body);
  if (!decoded) {
    return input;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded.text);
  } catch {
    return input;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return input;
  }

  const bodyObj = { ...(parsed as Record<string, unknown>) };
  if (typeof bodyObj.system === "string") {
    bodyObj.system = scanField(bodyObj.system, "input", sinkOperation, model);
  } else if (Array.isArray(bodyObj.system)) {
    bodyObj.system = scanConverseBlocks(
      bodyObj.system,
      "input",
      sinkOperation,
      model,
    );
  }
  if (Array.isArray(bodyObj.messages)) {
    bodyObj.messages = scanModelMessages(bodyObj.messages, sinkOperation, model);
  }
  if (typeof bodyObj.inputText === "string") {
    bodyObj.inputText = scanField(bodyObj.inputText, "input", sinkOperation, model);
  }
  if (typeof bodyObj.prompt === "string") {
    bodyObj.prompt = scanField(bodyObj.prompt, "input", sinkOperation, model);
  }

  const encoded = JSON.stringify(bodyObj);
  return {
    ...input,
    body: decoded.kind === "string" ? encoded : new TextEncoder().encode(encoded),
  };
}

export function redactInvokeOutput(output: unknown, model?: string): unknown {
  if (!output || typeof output !== "object") {
    return output;
  }
  const obj = output as Record<string, unknown>;
  const decoded = decodeBody(obj.body);
  if (!decoded) {
    return output;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded.text);
  } catch {
    return output;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return output;
  }

  const bodyObj = parsed as Record<string, unknown>;
  if (Array.isArray(bodyObj.content)) {
    for (const block of bodyObj.content) {
      if (block && typeof block === "object") {
        const b = block as Record<string, unknown>;
        if (typeof b.text === "string") {
          b.text = scanField(b.text, "output", "invoke_model.response", model);
        }
      }
    }
  }
  if (Array.isArray(bodyObj.results)) {
    for (const item of bodyObj.results) {
      if (item && typeof item === "object") {
        const r = item as Record<string, unknown>;
        if (typeof r.outputText === "string") {
          r.outputText = scanField(r.outputText, "output", "invoke_model.response", model);
        }
      }
    }
  }
  if (bodyObj.output && typeof bodyObj.output === "object") {
    const msg = (bodyObj.output as Record<string, unknown>).message as
      | Record<string, unknown>
      | undefined;
    if (msg && Array.isArray(msg.content)) {
      msg.content = scanConverseBlocks(
        msg.content,
        "output",
        "invoke_model.response",
        model,
      );
    }
  }
  if (typeof bodyObj.generation === "string") {
    bodyObj.generation = scanField(
      bodyObj.generation,
      "output",
      "invoke_model.response",
      model,
    );
  }

  const encoded = JSON.stringify(bodyObj);
  obj.body =
    decoded.kind === "string" ? encoded : new TextEncoder().encode(encoded);
  return output;
}
