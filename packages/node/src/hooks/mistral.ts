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

const HOOKED_KEY = Symbol.for("zasp.firewall.mistral.hooked.v1");
const TOOL_ROLES = new Set(["tool", "function"]);

interface ChatProtoLike {
  complete?: (...args: unknown[]) => unknown;
  stream?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface MistralExportLike {
  Chat?: { prototype?: ChatProtoLike };
  Mistral?: { prototype?: Record<string, unknown> };
  default?: MistralExportLike;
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
    sinkPackage: "@mistralai/mistralai",
    sinkOperation,
    provider: "mistral",
    model,
  }).text;
}

function scanContent(
  content: unknown,
  direction: GuardrailDirection,
  sinkOperation: string,
  model?: string,
): unknown {
  if (typeof content === "string") {
    return scanStr(content, direction, sinkOperation, model);
  }
  if (Array.isArray(content)) {
    return content.map((part) => {
      if (typeof part === "string") {
        return scanStr(part, direction, sinkOperation, model);
      }
      if (part && typeof part === "object") {
        const cloned = { ...(part as Record<string, unknown>) };
        if (typeof cloned.text === "string") {
          cloned.text = scanStr(cloned.text, direction, sinkOperation, model);
        }
        return cloned;
      }
      return part;
    });
  }
  return content;
}

function scanRequest(
  rawReq: unknown,
  sinkOperation: string,
): { safeReq: unknown; model?: string } {
  if (!rawReq || typeof rawReq !== "object") {
    return { safeReq: rawReq };
  }
  const req = rawReq as Record<string, unknown>;
  const model = typeof req.model === "string" ? req.model : undefined;
  getRuntime().recordModelCall("mistral", model);

  const cloned: Record<string, unknown> = { ...req };
  if (Array.isArray(cloned.messages)) {
    cloned.messages = cloned.messages.map((msg) => {
      if (!msg || typeof msg !== "object") {
        return msg;
      }
      const copy = { ...(msg as Record<string, unknown>) };
      const role = String(copy.role ?? "").toLowerCase();
      const dir: GuardrailDirection = TOOL_ROLES.has(role)
        ? "tool_result"
        : "input";
      if (copy.content !== undefined && copy.content !== null) {
        copy.content = scanContent(copy.content, dir, sinkOperation, model);
      }
      return copy;
    });
  }
  return { safeReq: cloned, model };
}

function redactResponse(resp: unknown, model?: string): unknown {
  if (!resp || typeof resp !== "object") {
    return resp;
  }
  const choices = (resp as { choices?: unknown }).choices;
  if (!Array.isArray(choices)) {
    return resp;
  }
  for (const choice of choices) {
    if (!choice || typeof choice !== "object") continue;
    const msg = (choice as { message?: Record<string, unknown> }).message;
    if (!msg || typeof msg !== "object") continue;
    if (msg.content !== undefined && msg.content !== null) {
      msg.content = scanContent(
        msg.content,
        "output",
        "chat.complete.response",
        model,
      );
    }
  }
  return resp;
}

function wrapMistralStream(stream: unknown, model?: string): unknown {
  if (
    !stream ||
    typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !==
      "function"
  ) {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;
  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedMistralIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: "@mistralai/mistralai",
            sinkOperation: "chat.stream",
            provider: "mistral",
            model,
          });
          let lastEv: Record<string, unknown> | undefined;
          let flushed = false;
          try {
            for await (const ev of target) {
              const data = ev?.data as
                | { choices?: Array<Record<string, unknown>> }
                | undefined;
              const choices = data?.choices;
              if (Array.isArray(choices)) {
                let hitFinish = false;
                for (const ch of choices) {
                  const delta = ch?.delta as
                    | { content?: unknown }
                    | undefined;
                  if (
                    delta &&
                    typeof delta.content === "string" &&
                    delta.content.length > 0
                  ) {
                    lastEv = ev;
                    delta.content = scanner.pushChunk(delta.content);
                  } else if (delta && Array.isArray(delta.content)) {
                    for (const part of delta.content) {
                      if (
                        part &&
                        typeof part === "object" &&
                        typeof (part as { text?: unknown }).text === "string"
                      ) {
                        const p = part as { text: string };
                        if (p.text.length > 0) {
                          lastEv = ev;
                          p.text = scanner.pushChunk(p.text);
                        }
                      }
                    }
                  }
                  if (ch?.finishReason || ch?.finish_reason) {
                    hitFinish = true;
                  }
                }
                if (hitFinish && !flushed) {
                  flushed = true;
                  const tail = scanner.finish();
                  if (tail && lastEv) {
                    yield {
                      ...lastEv,
                      data: {
                        ...((lastEv.data as Record<string, unknown>) ?? {}),
                        choices: [
                          {
                            index: 0,
                            delta: { role: "assistant", content: tail },
                            finishReason: null,
                          },
                        ],
                      },
                    };
                  }
                }
              }
              yield ev;
            }
            if (!flushed) {
              flushed = true;
              const tail = scanner.finish();
              if (tail && lastEv) {
                yield {
                  ...lastEv,
                  data: {
                    ...((lastEv.data as Record<string, unknown>) ?? {}),
                    choices: [
                      {
                        index: 0,
                        delta: { role: "assistant", content: tail },
                        finishReason: null,
                      },
                    ],
                  },
                };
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

function wrapChatPrototype(proto: ChatProtoLike): void {
  if (proto[HOOKED_KEY]) {
    return;
  }

  if (typeof proto.complete === "function") {
    const origComplete = proto.complete;
    proto.complete = async function zaspWrappedMistralComplete(
      this: unknown,
      ...args: unknown[]
    ): Promise<unknown> {
      let safeArgs = args;
      let model: string | undefined;
      try {
        const prepared = scanRequest(args[0], "chat.complete");
        safeArgs = [prepared.safeReq, ...args.slice(1)];
        model = prepared.model;
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        safeArgs = args;
      }
      const result = await origComplete.apply(this, safeArgs);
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

  if (typeof proto.stream === "function") {
    const origStream = proto.stream;
    proto.stream = async function zaspWrappedMistralStream(
      this: unknown,
      ...args: unknown[]
    ): Promise<unknown> {
      let safeArgs = args;
      let model: string | undefined;
      try {
        const prepared = scanRequest(args[0], "chat.stream");
        safeArgs = [prepared.safeReq, ...args.slice(1)];
        model = prepared.model;
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        safeArgs = args;
      }
      const stream = await origStream.apply(this, safeArgs);
      return wrapMistralStream(stream, model);
    };
  }

  proto[HOOKED_KEY] = true;
}

function wrapMistralChatGetter(mistralProto: Record<string, unknown>): boolean {
  const sym = Symbol.for("zasp.firewall.mistralClient.hooked.v1");
  if ((mistralProto as Record<symbol, unknown>)[sym]) {
    return true;
  }
  const desc = Object.getOwnPropertyDescriptor(mistralProto, "chat");
  if (!desc || typeof desc.get !== "function") {
    return false;
  }
  const origGet = desc.get;
  Object.defineProperty(mistralProto, "chat", {
    configurable: true,
    enumerable: desc.enumerable,
    get(this: unknown) {
      const chatObj = origGet.call(this);
      if (chatObj && typeof chatObj === "object") {
        const chatProto = Object.getPrototypeOf(chatObj) as ChatProtoLike | null;
        if (chatProto) {
          wrapChatPrototype(chatProto);
        }
      }
      return chatObj;
    },
  });
  (mistralProto as Record<symbol, unknown>)[sym] = true;
  return true;
}

export function hookMistralModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility("@mistralai/mistralai", {
    ...opts,
    mod,
  });
  if (!compat.supported) {
    return false;
  }

  const root = mod as MistralExportLike;
  let hooked = false;

  const chatProto = (root.Chat ?? root.default?.Chat)?.prototype;
  if (chatProto) {
    wrapChatPrototype(chatProto);
    hooked = true;
  }

  const mistralProto = (root.Mistral ?? root.default?.Mistral)?.prototype;
  if (mistralProto && wrapMistralChatGetter(mistralProto)) {
    hooked = true;
  }

  if (!hooked) {
    return false;
  }

  getRuntime().registerHook("@mistralai/mistralai", compat.version);
  return true;
}
