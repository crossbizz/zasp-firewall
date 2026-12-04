import { isFirewallBlockedError } from "../fail-open.js";
import { createStreamScanner } from "../guardrail-scan.js";
import { getRuntime } from "../runtime.js";
import {
  redactConverseOutput,
  redactInvokeOutput,
  scanConverseInput,
  scanInvokeInput,
} from "./bedrock-payload.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.bedrock.hooked.v1");
const SINK_PKG = "@aws-sdk/client-bedrock-runtime";

type BedrockOp =
  | "ConverseCommand"
  | "ConverseStreamCommand"
  | "InvokeModelCommand"
  | "InvokeModelWithResponseStreamCommand";

const SUPPORTED_COMMANDS = new Set<string>([
  "ConverseCommand",
  "ConverseStreamCommand",
  "InvokeModelCommand",
  "InvokeModelWithResponseStreamCommand",
]);

interface BedrockClientProtoLike {
  send?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface BedrockModuleLike {
  BedrockRuntimeClient?: { prototype?: BedrockClientProtoLike };
  BedrockRuntime?: { prototype?: BedrockClientProtoLike };
  default?: {
    BedrockRuntimeClient?: { prototype?: BedrockClientProtoLike };
  };
}

interface AwsCommandLike {
  constructor?: { name?: string };
  input?: Record<string, unknown>;
}

function wrapConverseStream(stream: unknown, model?: string): unknown {
  if (!stream || typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;

  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedConverseIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: SINK_PKG,
            sinkOperation: "converse_stream",
            provider: "bedrock",
            model,
          });
          let lastDeltaEv: Record<string, unknown> | undefined;
          let flushed = false;
          const makeDelta = (text: string): Record<string, unknown> => {
            const base = (lastDeltaEv?.contentBlockDelta as Record<string, unknown>) ?? {};
            const baseDelta = (base.delta as Record<string, unknown>) ?? {};
            return {
              ...lastDeltaEv,
              contentBlockDelta: { ...base, delta: { ...baseDelta, text } },
            };
          };
          try {
            for await (const ev of target) {
              const cbd = ev?.contentBlockDelta as Record<string, unknown> | undefined;
              const delta = cbd?.delta as Record<string, unknown> | undefined;
              if (typeof delta?.text === "string" && delta.text.length > 0) {
                lastDeltaEv = ev;
                const safe = scanner.pushChunk(delta.text);
                yield makeDelta(safe);
                continue;
              }
              if (("contentBlockStop" in ev || "messageStop" in ev) && !flushed) {
                flushed = true;
                const tail = scanner.finish();
                if (tail && lastDeltaEv) {
                  yield makeDelta(tail);
                }
                yield ev;
                continue;
              }
              yield ev;
            }
            if (!flushed) {
              flushed = true;
              const tail = scanner.finish();
              if (tail && lastDeltaEv) {
                yield makeDelta(tail);
              }
            }
          } finally {
            scanner.free();
          }
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

type InvokeChunkKind = "claude" | "titan" | "llama" | "nova" | "";

function extractInvokeChunkText(parsed: Record<string, unknown>): {
  text?: string;
  kind: InvokeChunkKind;
} {
  const delta = parsed.delta as Record<string, unknown> | undefined;
  if (typeof delta?.text === "string") {
    return { text: delta.text, kind: "claude" };
  }
  if (typeof parsed.outputText === "string") {
    return { text: parsed.outputText, kind: "titan" };
  }
  if (typeof parsed.generation === "string") {
    return { text: parsed.generation, kind: "llama" };
  }
  const cbd = parsed.contentBlockDelta as Record<string, unknown> | undefined;
  const cbdDelta = cbd?.delta as Record<string, unknown> | undefined;
  if (typeof cbdDelta?.text === "string") {
    return { text: cbdDelta.text, kind: "nova" };
  }
  return { kind: "" };
}

function buildInvokeChunkEvent(
  template: Record<string, unknown>,
  kind: InvokeChunkKind,
  text: string,
): Record<string, unknown> {
  const updated: Record<string, unknown> = { ...template };
  if (kind === "claude") {
    const prevDelta = (template.delta as Record<string, unknown>) ?? {};
    updated.delta = { ...prevDelta, text };
  } else if (kind === "titan") {
    updated.outputText = text;
  } else if (kind === "llama") {
    updated.generation = text;
  } else if (kind === "nova") {
    const prevCbd = (template.contentBlockDelta as Record<string, unknown>) ?? {};
    const prevDelta = (prevCbd.delta as Record<string, unknown>) ?? {};
    updated.contentBlockDelta = { ...prevCbd, delta: { ...prevDelta, text } };
  }
  return { chunk: { bytes: new TextEncoder().encode(JSON.stringify(updated)) } };
}

function wrapInvokeStream(stream: unknown, model?: string): unknown {
  if (!stream || typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;

  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedInvokeIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: SINK_PKG,
            sinkOperation: "invoke_model_with_response_stream",
            provider: "bedrock",
            model,
          });
          let lastTemplate: { obj: Record<string, unknown>; kind: InvokeChunkKind } | undefined;
          let flushed = false;
          try {
            for await (const ev of target) {
              const chunk = ev?.chunk as Record<string, unknown> | undefined;
              const rawBytes = chunk?.bytes;
              if (!(rawBytes instanceof Uint8Array)) {
                yield ev;
                continue;
              }
              let parsed: Record<string, unknown>;
              try {
                const obj = JSON.parse(new TextDecoder().decode(rawBytes));
                if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
                  yield ev;
                  continue;
                }
                parsed = obj as Record<string, unknown>;
              } catch {
                yield ev;
                continue;
              }

              const { text, kind } = extractInvokeChunkText(parsed);
              if (typeof text === "string" && text.length > 0 && kind) {
                lastTemplate = { obj: parsed, kind };
                const safe = scanner.pushChunk(text);
                yield buildInvokeChunkEvent(parsed, kind, safe);
                continue;
              }

              const isStop =
                parsed.type === "content_block_stop" ||
                parsed.type === "message_stop" ||
                "contentBlockStop" in parsed ||
                "messageStop" in parsed;
              if (isStop && !flushed) {
                flushed = true;
                const tail = scanner.finish();
                if (tail && lastTemplate) {
                  yield buildInvokeChunkEvent(lastTemplate.obj, lastTemplate.kind, tail);
                }
                yield ev;
                continue;
              }
              yield ev;
            }
            if (!flushed) {
              flushed = true;
              const tail = scanner.finish();
              if (tail && lastTemplate) {
                yield buildInvokeChunkEvent(lastTemplate.obj, lastTemplate.kind, tail);
              }
            }
          } finally {
            scanner.free();
          }
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function wrapBedrockClientProto(proto: BedrockClientProtoLike): boolean {
  if (proto[HOOKED_KEY] || typeof proto.send !== "function") {
    return false;
  }
  const origSend = proto.send;

  proto.send = function zaspWrappedBedrockSend(
    this: unknown,
    ...args: unknown[]
  ): unknown {
    const cmd = args[0] as AwsCommandLike | undefined;
    const cmdName = cmd?.constructor?.name ?? "";
    if (!SUPPORTED_COMMANDS.has(cmdName) || !cmd?.input || typeof cmd.input !== "object") {
      return origSend.apply(this, args);
    }

    const op = cmdName as BedrockOp;
    const model =
      typeof cmd.input.modelId === "string" ? cmd.input.modelId : undefined;
    getRuntime().recordModelCall("bedrock", model);

    try {
      if (op === "ConverseCommand" || op === "ConverseStreamCommand") {
        cmd.input = scanConverseInput(cmd.input, op.toLowerCase(), model);
      } else {
        cmd.input = scanInvokeInput(cmd.input, op.toLowerCase(), model);
      }
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        return Promise.reject(err);
      }
      // Fail open on unexpected internal error.
    }

    const result = origSend.apply(this, args);
    if (!result || typeof (result as Promise<unknown>).then !== "function") {
      return result;
    }

    return (result as Promise<unknown>).then((response) => {
      try {
        if (op === "ConverseCommand") {
          return redactConverseOutput(response, model);
        }
        if (op === "ConverseStreamCommand" && response && typeof response === "object") {
          const obj = response as Record<string, unknown>;
          if (obj.stream) {
            obj.stream = wrapConverseStream(obj.stream, model);
          }
          return response;
        }
        if (op === "InvokeModelCommand") {
          return redactInvokeOutput(response, model);
        }
        if (
          op === "InvokeModelWithResponseStreamCommand" &&
          response &&
          typeof response === "object"
        ) {
          const obj = response as Record<string, unknown>;
          if (obj.body) {
            obj.body = wrapInvokeStream(obj.body, model);
          }
          return response;
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        return response;
      }
      return response;
    });
  };

  proto[HOOKED_KEY] = true;
  return true;
}

export function hookBedrockModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility(SINK_PKG, { ...opts, mod });
  if (!compat.supported) {
    return false;
  }

  const m = mod as BedrockModuleLike;
  const proto =
    m.BedrockRuntimeClient?.prototype ??
    m.default?.BedrockRuntimeClient?.prototype ??
    m.BedrockRuntime?.prototype;
  if (!proto) {
    return false;
  }

  const patched = wrapBedrockClientProto(proto);
  if (patched) {
    getRuntime().registerHook(SINK_PKG, compat.version);
  }
  return true;
}
