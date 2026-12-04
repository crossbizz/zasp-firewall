import { isFirewallBlockedError } from "../fail-open.js";
import {
  type GuardrailDirection,
  createStreamScanner,
  scanText,
} from "../guardrail-scan.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.googleGenai.hooked.v1");
const TOOL_ROLES = new Set(["function", "tool"]);

interface ModelsProtoLike {
  generateContentInternal?: (...args: unknown[]) => unknown;
  generateContentStreamInternal?: (...args: unknown[]) => unknown;
  generateContent?: (...args: unknown[]) => unknown;
  generateContentStream?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface GoogleGenAIExportLike {
  Models?: { prototype?: ModelsProtoLike };
  GoogleGenAI?: { prototype?: Record<string, unknown> };
  default?: GoogleGenAIExportLike;
}

function scanStr(
  text: string,
  direction: GuardrailDirection,
  sinkOperation: string,
  model?: string,
): string {
  return scanText({
    direction,
    text,
    sinkPackage: "@google/genai",
    sinkOperation,
    provider: "google",
    model,
  }).text;
}

function scanNestedValue(
  value: unknown,
  direction: GuardrailDirection,
  sinkOperation: string,
  model?: string,
): unknown {
  if (typeof value === "string") {
    return scanStr(value, direction, sinkOperation, model);
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      scanNestedValue(item, direction, sinkOperation, model),
    );
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scanNestedValue(v, direction, sinkOperation, model);
    }
    return out;
  }
  return value;
}

function scanPart(
  part: unknown,
  defaultDirection: GuardrailDirection,
  sinkOperation: string,
  model?: string,
): unknown {
  if (typeof part === "string") {
    return scanStr(part, defaultDirection, sinkOperation, model);
  }
  if (!part || typeof part !== "object") {
    return part;
  }
  const cloned = { ...(part as Record<string, unknown>) };
  if (typeof cloned.text === "string") {
    cloned.text = scanStr(cloned.text, defaultDirection, sinkOperation, model);
  }
  for (const key of [
    "functionResponse",
    "function_response",
    "toolResponse",
    "tool_response",
  ]) {
    if (cloned[key] !== undefined && cloned[key] !== null) {
      cloned[key] = scanNestedValue(
        cloned[key],
        "tool_result",
        sinkOperation,
        model,
      );
    }
  }
  return cloned;
}

function scanContents(
  contents: unknown,
  defaultDirection: GuardrailDirection,
  sinkOperation: string,
  model?: string,
): unknown {
  if (typeof contents === "string") {
    return scanStr(contents, defaultDirection, sinkOperation, model);
  }
  if (Array.isArray(contents)) {
    return contents.map((item) =>
      scanContents(item, defaultDirection, sinkOperation, model),
    );
  }
  if (!contents || typeof contents !== "object") {
    return contents;
  }
  const obj = { ...(contents as Record<string, unknown>) };
  const role = String(obj.role ?? "").toLowerCase();
  const dir: GuardrailDirection = TOOL_ROLES.has(role)
    ? "tool_result"
    : defaultDirection;
  if (Array.isArray(obj.parts)) {
    obj.parts = obj.parts.map((p) => scanPart(p, dir, sinkOperation, model));
  }
  return scanPart(obj, dir, sinkOperation, model);
}

function scanParams(
  rawParams: unknown,
  sinkOperation: string,
): { safeParams: unknown; model?: string } {
  if (!rawParams || typeof rawParams !== "object") {
    return { safeParams: rawParams };
  }
  const params = rawParams as Record<string, unknown>;
  const model = typeof params.model === "string" ? params.model : undefined;
  getRuntime().recordModelCall("google", model);

  const cloned: Record<string, unknown> = { ...params };
  if (cloned.contents !== undefined && cloned.contents !== null) {
    cloned.contents = scanContents(
      cloned.contents,
      "input",
      sinkOperation,
      model,
    );
  }
  if (cloned.config && typeof cloned.config === "object") {
    const cfg = { ...(cloned.config as Record<string, unknown>) };
    for (const key of ["systemInstruction", "system_instruction"]) {
      if (cfg[key] !== undefined && cfg[key] !== null) {
        cfg[key] = scanContents(cfg[key], "input", sinkOperation, model);
      }
    }
    cloned.config = cfg;
  }
  return { safeParams: cloned, model };
}

function redactResponse(resp: unknown, model?: string): unknown {
  if (!resp || typeof resp !== "object") {
    return resp;
  }
  const candidates = (resp as { candidates?: unknown }).candidates;
  if (!Array.isArray(candidates)) {
    return resp;
  }
  for (const cand of candidates) {
    if (!cand || typeof cand !== "object") continue;
    const content = (cand as { content?: { parts?: unknown } }).content;
    const parts = content?.parts;
    if (!Array.isArray(parts)) continue;
    for (const part of parts) {
      if (!part || typeof part !== "object") continue;
      const p = part as { text?: unknown };
      if (typeof p.text === "string" && p.text) {
        p.text = scanStr(
          p.text,
          "output",
          "models.generateContent.response",
          model,
        );
      }
    }
  }
  return resp;
}

function cloneGeminiChunkWithText(template: unknown, text: string): unknown {
  if (!template || typeof template !== "object") {
    return { candidates: [{ content: { role: "model", parts: [{ text }] } }] };
  }
  const proto = Object.getPrototypeOf(template);
  const cloned = Object.assign(Object.create(proto), template) as {
    candidates?: Array<Record<string, unknown>>;
  };
  cloned.candidates = [
    {
      content: {
        role: "model",
        parts: [{ text }],
      },
      index: 0,
    },
  ];
  return cloned;
}

function wrapGeminiStream(stream: unknown, model?: string): unknown {
  if (
    !stream ||
    typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !==
      "function"
  ) {
    return stream;
  }
  const origStream = stream as AsyncIterable<unknown>;
  return (async function* guardedGeminiStream() {
    const scanner = createStreamScanner({
      direction: "output",
      sinkPackage: "@google/genai",
      sinkOperation: "models.generateContentStream",
      provider: "google",
      model,
    });
    let lastChunk: unknown;
    try {
      for await (const chunk of origStream) {
        const candidates = (chunk as { candidates?: unknown })?.candidates;
        if (Array.isArray(candidates)) {
          for (const cand of candidates) {
            const parts = (cand as { content?: { parts?: unknown } })?.content
              ?.parts;
            if (!Array.isArray(parts)) continue;
            for (const part of parts) {
              const p = part as { text?: unknown };
              if (typeof p?.text === "string" && p.text.length > 0) {
                lastChunk = chunk;
                p.text = scanner.pushChunk(p.text);
              }
            }
          }
        }
        yield chunk;
      }
      const tail = scanner.finish();
      if (tail && lastChunk) {
        yield cloneGeminiChunkWithText(lastChunk, tail);
      }
    } finally {
      scanner.free();
    }
  })();
}

function wrapModelsPrototype(proto: ModelsProtoLike): void {
  if (proto[HOOKED_KEY]) {
    return;
  }

  const genKey: "generateContentInternal" | "generateContent" | undefined =
    typeof proto.generateContentInternal === "function"
      ? "generateContentInternal"
      : typeof proto.generateContent === "function"
        ? "generateContent"
        : undefined;

  if (genKey) {
    const origGen = proto[genKey]!;
    proto[genKey] = async function zaspWrappedGeminiGenerate(
      this: unknown,
      ...args: unknown[]
    ): Promise<unknown> {
      let safeArgs = args;
      let model: string | undefined;
      try {
        const prepared = scanParams(args[0], "models.generateContent");
        safeArgs = [prepared.safeParams, ...args.slice(1)];
        model = prepared.model;
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        safeArgs = args;
      }
      const result = await origGen.apply(this, safeArgs);
      try {
        return redactResponse(result, model);
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        return result;
      }
    };
  }

  const streamKey:
    | "generateContentStreamInternal"
    | "generateContentStream"
    | undefined =
    typeof proto.generateContentStreamInternal === "function"
      ? "generateContentStreamInternal"
      : typeof proto.generateContentStream === "function"
        ? "generateContentStream"
        : undefined;

  if (streamKey) {
    const origStream = proto[streamKey]!;
    proto[streamKey] = async function zaspWrappedGeminiStream(
      this: unknown,
      ...args: unknown[]
    ): Promise<unknown> {
      let safeArgs = args;
      let model: string | undefined;
      try {
        const prepared = scanParams(args[0], "models.generateContentStream");
        safeArgs = [prepared.safeParams, ...args.slice(1)];
        model = prepared.model;
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        safeArgs = args;
      }
      const stream = await origStream.apply(this, safeArgs);
      return wrapGeminiStream(stream, model);
    };
  }

  proto[HOOKED_KEY] = true;
}

export function hookGoogleGenAIModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility("@google/genai", { ...opts, mod });
  if (!compat.supported) {
    return false;
  }

  const root = mod as GoogleGenAIExportLike;
  const modelsCtor = root.Models ?? root.default?.Models;
  const modelsProto = modelsCtor?.prototype;
  if (!modelsProto) {
    return false;
  }

  wrapModelsPrototype(modelsProto);
  getRuntime().registerHook("@google/genai", compat.version);
  return true;
}
