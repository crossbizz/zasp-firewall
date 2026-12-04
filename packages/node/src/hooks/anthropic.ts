import { isFirewallBlockedError } from "../fail-open.js";
import { createStreamScanner } from "../guardrail-scan.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import {
  makeRejectedApiPromise,
  redactAnthropicMessage,
  scanAnthropicBody,
  wrapApiPromise,
} from "./llm-payload.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.anthropic.hooked.v1");

interface MessagesProtoLike {
  create?: (...args: unknown[]) => unknown;
  stream?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface AnthropicExportLike {
  Anthropic?: AnthropicExportLike;
  default?: AnthropicExportLike;
  Messages?: { prototype?: MessagesProtoLike };
}

function wrapAnthropicStream(stream: unknown, model?: string): unknown {
  if (!stream || typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;

  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedAnthropicIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: "@anthropic-ai/sdk",
            sinkOperation: "messages.stream",
            provider: "anthropic",
            model,
          });
          let lastDeltaEv: Record<string, unknown> | undefined;
          let flushed = false;
          try {
            for await (const ev of target) {
              const evType = ev?.type;
              if (evType === "content_block_delta") {
                const delta = ev.delta as Record<string, unknown> | undefined;
                if (delta?.type === "text_delta" && typeof delta.text === "string" && delta.text.length > 0) {
                  lastDeltaEv = ev;
                  const safe = scanner.pushChunk(delta.text);
                  yield { ...ev, delta: { ...delta, text: safe } };
                  continue;
                }
                yield ev;
                continue;
              }
              if ((evType === "content_block_stop" || evType === "message_stop") && !flushed) {
                flushed = true;
                const tail = scanner.finish();
                if (tail && lastDeltaEv) {
                  const lastDelta = (lastDeltaEv.delta as Record<string, unknown>) ?? {
                    type: "text_delta",
                  };
                  yield {
                    ...lastDeltaEv,
                    delta: { ...lastDelta, text: tail },
                  };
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
                const lastDelta = (lastDeltaEv.delta as Record<string, unknown>) ?? {
                  type: "text_delta",
                };
                yield {
                  ...lastDeltaEv,
                  delta: { ...lastDelta, text: tail },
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

function wrapMessagesPrototype(proto: MessagesProtoLike): void {
  if (proto[HOOKED_KEY]) {
    return;
  }

  if (typeof proto.create === "function") {
    const origCreate = proto.create;
    proto.create = function zaspWrappedAnthropicCreate(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      const rawBody = args[0];
      let safeArgs = args;
      let model: string | undefined;
      let isStream = false;

      if (rawBody && typeof rawBody === "object") {
        const bodyObj = rawBody as Record<string, unknown>;
        model = typeof bodyObj.model === "string" ? bodyObj.model : undefined;
        getRuntime().recordModelCall("anthropic", model);
        isStream = Boolean(bodyObj.stream);
        try {
          const sanitizedBody = scanAnthropicBody(bodyObj, {
            sinkPackage: "@anthropic-ai/sdk",
            sinkOperation: "messages.create",
            provider: "anthropic",
            model,
          });
          safeArgs = [sanitizedBody, ...args.slice(1)];
        } catch (err) {
          if (isFirewallBlockedError(err)) {
            return makeRejectedApiPromise(err);
          }
          safeArgs = args;
        }
      }

      const res = origCreate.apply(this, safeArgs);
      return wrapApiPromise(res, (data) => {
        if (isStream) {
          return wrapAnthropicStream(data, model);
        }
        try {
          return redactAnthropicMessage(data, {
            sinkPackage: "@anthropic-ai/sdk",
            sinkOperation: "messages.response",
            provider: "anthropic",
            model,
          });
        } catch (err) {
          if (isFirewallBlockedError(err)) {
            throw err;
          }
          return data;
        }
      });
    };
  }

  if (typeof proto.stream === "function") {
    const origStream = proto.stream;
    proto.stream = function zaspWrappedAnthropicStream(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      const rawBody = args[0];
      let safeArgs = args;
      if (rawBody && typeof rawBody === "object") {
        const bodyObj = rawBody as Record<string, unknown>;
        const model = typeof bodyObj.model === "string" ? bodyObj.model : undefined;
        try {
          const sanitizedBody = scanAnthropicBody(bodyObj, {
            sinkPackage: "@anthropic-ai/sdk",
            sinkOperation: "messages.stream",
            provider: "anthropic",
            model,
          });
          safeArgs = [sanitizedBody, ...args.slice(1)];
        } catch (err) {
          if (isFirewallBlockedError(err)) {
            throw err;
          }
          safeArgs = args;
        }
      }
      return origStream.apply(this, safeArgs);
    };
  }

  proto[HOOKED_KEY] = true;
}

export function hookAnthropicModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility("@anthropic-ai/sdk", { ...opts, mod });
  if (!compat.supported) {
    return false;
  }

  const root = mod as AnthropicExportLike;
  const messagesCtor =
    root.Messages ?? root.Anthropic?.Messages ?? root.default?.Messages;
  const messagesProto = messagesCtor?.prototype;
  if (!messagesProto) {
    return false;
  }

  wrapMessagesPrototype(messagesProto);
  getRuntime().registerHook("@anthropic-ai/sdk", compat.version);
  return true;
}
