import { isFirewallBlockedError } from "../fail-open.js";
import { createStreamScanner, scanText } from "../guardrail-scan.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import {
  makeRejectedApiPromise,
  redactOpenAIChatResponse,
  redactOpenAIResponsesObject,
  scanOpenAIMessages,
  scanOpenAIResponsesBody,
  wrapApiPromise,
} from "./llm-payload.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.openai.hooked.v1");

interface ResourceProtoLike {
  create?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface OpenAIExportLike {
  OpenAI?: OpenAIExportLike;
  default?: OpenAIExportLike;
  Chat?: { Completions?: { prototype?: ResourceProtoLike } };
  Responses?: { prototype?: ResourceProtoLike };
}

function cloneChatChunkWithContent(template: Record<string, unknown>, text: string): Record<string, unknown> {
  const choices = Array.isArray(template.choices) ? template.choices : [];
  const first = choices[0] && typeof choices[0] === "object"
    ? (choices[0] as Record<string, unknown>)
    : {};
  const delta = first.delta && typeof first.delta === "object"
    ? { ...(first.delta as Record<string, unknown>), content: text }
    : { content: text };
  return {
    ...template,
    choices: [{ ...first, delta, finish_reason: null }, ...choices.slice(1)],
  };
}

function wrapChatStream(stream: unknown, model?: string): unknown {
  if (!stream || typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;

  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedChatIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: "openai",
            sinkOperation: "chat.completions.stream",
            provider: "openai",
            model,
          });
          let lastDeltaChunk: Record<string, unknown> | undefined;
          let flushed = false;
          try {
            for await (const chunk of target) {
              const choices = Array.isArray(chunk?.choices) ? chunk.choices : [];
              const first = choices[0] as
                | { delta?: { content?: unknown }; finish_reason?: unknown }
                | undefined;
              const content = first?.delta?.content;
              const finishReason = first?.finish_reason ?? null;

              if (typeof content === "string" && content.length > 0) {
                lastDeltaChunk = chunk;
                const safe = scanner.pushChunk(content);
                let outText = safe;
                if (finishReason !== null && !flushed) {
                  flushed = true;
                  outText = safe + scanner.finish();
                }
                const nextFirst = {
                  ...first,
                  delta: { ...first!.delta, content: outText },
                };
                yield { ...chunk, choices: [nextFirst, ...choices.slice(1)] };
                continue;
              }

              if (finishReason !== null && !flushed) {
                flushed = true;
                const tail = scanner.finish();
                if (tail && lastDeltaChunk) {
                  yield cloneChatChunkWithContent(lastDeltaChunk, tail);
                }
              }
              yield chunk;
            }
            if (!flushed) {
              flushed = true;
              const tail = scanner.finish();
              if (tail && lastDeltaChunk) {
                yield cloneChatChunkWithContent(lastDeltaChunk, tail);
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

function wrapResponsesStream(stream: unknown, model?: string): unknown {
  if (!stream || typeof (stream as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return stream;
  }
  const origStream = stream as AsyncIterable<Record<string, unknown>>;

  return new Proxy(origStream, {
    get(target, prop, receiver) {
      if (prop === Symbol.asyncIterator) {
        return async function* guardedResponsesIterator() {
          const scanner = createStreamScanner({
            direction: "output",
            sinkPackage: "openai",
            sinkOperation: "responses.stream",
            provider: "openai",
            model,
          });
          let lastDeltaEv: Record<string, unknown> | undefined;
          let flushed = false;
          try {
            for await (const ev of target) {
              const evType = ev?.type;
              if (evType === "response.output_text.delta") {
                if (typeof ev.delta === "string" && ev.delta.length > 0) {
                  lastDeltaEv = ev;
                  yield { ...ev, delta: scanner.pushChunk(ev.delta) };
                  continue;
                }
                yield ev;
                continue;
              }
              if (evType === "response.output_text.done") {
                if (!flushed) {
                  flushed = true;
                  const tail = scanner.finish();
                  if (tail && lastDeltaEv) {
                    yield { ...lastDeltaEv, delta: tail };
                  }
                }
                if (typeof ev.text === "string" && ev.text.length > 0) {
                  const safe = scanText({
                    direction: "output",
                    text: ev.text,
                    sinkPackage: "openai",
                    sinkOperation: "responses.stream_done",
                    provider: "openai",
                    model,
                  }).text;
                  yield { ...ev, text: safe };
                  continue;
                }
                yield ev;
                continue;
              }
              if (evType === "response.completed") {
                if (!flushed) {
                  flushed = true;
                  const tail = scanner.finish();
                  if (tail && lastDeltaEv) {
                    yield { ...lastDeltaEv, delta: tail };
                  }
                }
                if (ev.response) {
                  redactOpenAIResponsesObject(ev.response, {
                    sinkPackage: "openai",
                    sinkOperation: "responses.response",
                    provider: "openai",
                    model,
                  });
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
                yield { ...lastDeltaEv, delta: tail };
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

function wrapCompletionsPrototype(proto: ResourceProtoLike): void {
  if (proto[HOOKED_KEY] || typeof proto.create !== "function") {
    return;
  }
  const origCreate = proto.create;
  proto.create = function zaspWrappedOpenAIChatCreate(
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
      getRuntime().recordModelCall("openai", model);
      isStream = Boolean(bodyObj.stream);
      try {
        const sanitizedBody = {
          ...bodyObj,
          messages: scanOpenAIMessages(bodyObj.messages, {
            sinkPackage: "openai",
            sinkOperation: "chat.completions.create",
            provider: "openai",
            model,
          }),
        };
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
        return wrapChatStream(data, model);
      }
      try {
        return redactOpenAIChatResponse(data, {
          sinkPackage: "openai",
          sinkOperation: "chat.completions.response",
          provider: "openai",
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
  proto[HOOKED_KEY] = true;
}

function wrapResponsesPrototype(proto: ResourceProtoLike): void {
  if (proto[HOOKED_KEY] || typeof proto.create !== "function") {
    return;
  }
  const origCreate = proto.create;
  proto.create = function zaspWrappedOpenAIResponsesCreate(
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
      getRuntime().recordModelCall("openai", model);
      isStream = Boolean(bodyObj.stream);
      try {
        const sanitizedBody = scanOpenAIResponsesBody(bodyObj, {
          sinkPackage: "openai",
          sinkOperation: "responses.create",
          provider: "openai",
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
        return wrapResponsesStream(data, model);
      }
      try {
        return redactOpenAIResponsesObject(data, {
          sinkPackage: "openai",
          sinkOperation: "responses.response",
          provider: "openai",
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
  proto[HOOKED_KEY] = true;
}

export function hookOpenAIModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility("openai", { ...opts, mod });
  if (!compat.supported) {
    return false;
  }

  const root = mod as OpenAIExportLike;
  const completionsProto =
    root.Chat?.Completions?.prototype ??
    root.OpenAI?.Chat?.Completions?.prototype ??
    root.default?.Chat?.Completions?.prototype;
  const responsesProto =
    root.Responses?.prototype ??
    root.OpenAI?.Responses?.prototype ??
    root.default?.Responses?.prototype;
  let hooked = false;

  if (completionsProto) {
    wrapCompletionsPrototype(completionsProto);
    hooked = true;
  }
  if (responsesProto) {
    wrapResponsesPrototype(responsesProto);
    hooked = true;
  }
  if (hooked) {
    getRuntime().registerHook("openai", compat.version);
  }
  return hooked;
}
