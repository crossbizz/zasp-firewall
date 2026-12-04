import { type GuardrailDirection, scanText } from "../guardrail-scan.js";

const OPENAI_TOOL_ROLES = new Set(["tool", "function"]);

interface WalkOpts {
  sinkPackage: string;
  sinkOperation: string;
  provider: string;
  model?: string;
}

function scanStr(text: string, direction: GuardrailDirection, opts: WalkOpts): string {
  return scanText({
    direction,
    text,
    sinkPackage: opts.sinkPackage,
    sinkOperation: opts.sinkOperation,
    provider: opts.provider,
    model: opts.model,
  }).text;
}

function scanContentParts(
  parts: unknown[],
  defaultDirection: GuardrailDirection,
  opts: WalkOpts,
): unknown[] {
  return parts.map((part) => {
    if (typeof part === "string") {
      return scanStr(part, defaultDirection, opts);
    }
    if (!part || typeof part !== "object") {
      return part;
    }
    const cloned = { ...(part as Record<string, unknown>) };
    const ptype = String(cloned.type ?? "");
    if (ptype === "tool_result") {
      cloned.content = scanNestedContent(cloned.content, "tool_result", opts);
    } else if (ptype === "document") {
      const src = cloned.source;
      if (src && typeof src === "object") {
        const srcCopy = { ...(src as Record<string, unknown>) };
        if (typeof srcCopy.data === "string") {
          srcCopy.data = scanStr(srcCopy.data, "tool_result", opts);
        }
        if (typeof srcCopy.content === "string" || Array.isArray(srcCopy.content)) {
          srcCopy.content = scanNestedContent(srcCopy.content, "tool_result", opts);
        }
        cloned.source = srcCopy;
      }
    } else if (ptype === "search_result") {
      if (typeof cloned.content === "string" || Array.isArray(cloned.content)) {
        cloned.content = scanNestedContent(cloned.content, "tool_result", opts);
      }
    } else if (typeof cloned.text === "string") {
      cloned.text = scanStr(cloned.text, defaultDirection, opts);
    } else if (typeof cloned.content === "string" || Array.isArray(cloned.content)) {
      cloned.content = scanNestedContent(cloned.content, defaultDirection, opts);
    }
    return cloned;
  });
}

function scanNestedContent(
  value: unknown,
  direction: GuardrailDirection,
  opts: WalkOpts,
): unknown {
  if (typeof value === "string") {
    return scanStr(value, direction, opts);
  }
  if (Array.isArray(value)) {
    return scanContentParts(value, direction, opts);
  }
  return value;
}

export function scanOpenAIMessages(messages: unknown, opts: WalkOpts): unknown {
  if (!Array.isArray(messages)) {
    return messages;
  }
  return messages.map((msg) => {
    if (!msg || typeof msg !== "object") {
      return msg;
    }
    const cloned = { ...(msg as Record<string, unknown>) };
    const role = String(cloned.role ?? "").toLowerCase();
    const direction: GuardrailDirection = OPENAI_TOOL_ROLES.has(role)
      ? "tool_result"
      : "input";
    if (cloned.content !== undefined && cloned.content !== null) {
      cloned.content = scanNestedContent(cloned.content, direction, opts);
    }
    return cloned;
  });
}

export function scanOpenAIResponsesBody(
  body: Record<string, unknown>,
  opts: WalkOpts,
): Record<string, unknown> {
  const cloned = { ...body };
  if (typeof cloned.instructions === "string") {
    cloned.instructions = scanStr(cloned.instructions, "input", opts);
  }
  if (typeof cloned.input === "string") {
    cloned.input = scanStr(cloned.input, "input", opts);
  } else if (Array.isArray(cloned.input)) {
    cloned.input = cloned.input.map((item) => {
      if (typeof item === "string") {
        return scanStr(item, "input", opts);
      }
      if (!item || typeof item !== "object") {
        return item;
      }
      const copy = { ...(item as Record<string, unknown>) };
      const itype = String(copy.type ?? "").toLowerCase();
      const role = String(copy.role ?? "").toLowerCase();
      const isTool =
        itype === "function_call_output" ||
        itype === "tool_result" ||
        itype === "mcp_call_output" ||
        OPENAI_TOOL_ROLES.has(role);
      const dir: GuardrailDirection = isTool ? "tool_result" : "input";
      if (typeof copy.output === "string" || Array.isArray(copy.output)) {
        copy.output = scanNestedContent(copy.output, dir, opts);
      }
      if (typeof copy.content === "string" || Array.isArray(copy.content)) {
        copy.content = scanNestedContent(copy.content, dir, opts);
      }
      if (typeof copy.text === "string") {
        copy.text = scanStr(copy.text, dir, opts);
      }
      return copy;
    });
  }
  return cloned;
}

export function scanAnthropicBody(
  body: Record<string, unknown>,
  opts: WalkOpts,
): Record<string, unknown> {
  const cloned = { ...body };
  if (typeof cloned.system === "string" || Array.isArray(cloned.system)) {
    cloned.system = scanNestedContent(cloned.system, "input", opts);
  }
  if (Array.isArray(cloned.messages)) {
    cloned.messages = cloned.messages.map((msg) => {
      if (!msg || typeof msg !== "object") {
        return msg;
      }
      const copy = { ...(msg as Record<string, unknown>) };
      if (copy.content !== undefined && copy.content !== null) {
        copy.content = scanNestedContent(copy.content, "input", opts);
      }
      return copy;
    });
  }
  return cloned;
}

export function redactOpenAIChatResponse(resp: unknown, opts: WalkOpts): unknown {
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
    if (typeof msg.content === "string" && msg.content) {
      msg.content = scanStr(msg.content, "output", opts);
    }
    if (typeof msg.refusal === "string" && msg.refusal) {
      msg.refusal = scanStr(msg.refusal, "output", opts);
    }
  }
  return resp;
}

export function redactOpenAIResponsesObject(resp: unknown, opts: WalkOpts): unknown {
  if (!resp || typeof resp !== "object") {
    return resp;
  }
  const obj = resp as { output?: unknown; output_text?: unknown };
  const output = obj.output;
  const collectedTexts: string[] = [];
  if (Array.isArray(output)) {
    for (const item of output) {
      if (!item || typeof item !== "object") continue;
      const content = (item as { content?: unknown }).content;
      if (!Array.isArray(content)) continue;
      for (const block of content) {
        if (!block || typeof block !== "object") continue;
        const b = block as { type?: unknown; text?: unknown };
        if (typeof b.text === "string" && b.text) {
          const safeText = scanStr(b.text, "output", opts);
          b.text = safeText;
          if (b.type === "output_text" || b.type === undefined) {
            collectedTexts.push(safeText);
          }
        }
      }
    }
  }
  if (typeof obj.output_text === "string" && obj.output_text) {
    obj.output_text =
      collectedTexts.length > 0
        ? collectedTexts.join("")
        : scanStr(obj.output_text, "output", opts);
  }
  return resp;
}

export function redactAnthropicMessage(msg: unknown, opts: WalkOpts): unknown {
  if (!msg || typeof msg !== "object") {
    return msg;
  }
  const content = (msg as { content?: unknown }).content;
  if (!Array.isArray(content)) {
    return msg;
  }
  for (const block of content) {
    if (!block || typeof block !== "object") continue;
    const b = block as { text?: unknown };
    if (typeof b.text === "string" && b.text) {
      b.text = scanStr(b.text, "output", opts);
    }
  }
  return msg;
}

export function wrapApiPromise<T>(
  origPromise: unknown,
  transform: (value: T) => T,
): unknown {
  if (!origPromise || typeof (origPromise as PromiseLike<T>).then !== "function") {
    return transform(origPromise as T);
  }
  const base = origPromise as Promise<T> & {
    withResponse?: () => Promise<{ data: T; response: unknown; request_id?: unknown }>;
    asResponse?: () => Promise<unknown>;
  };

  return new Proxy(base, {
    get(target, prop, receiver) {
      if (prop === "then") {
        return (
          onFulfilled?: ((value: T) => unknown) | null,
          onRejected?: ((reason: unknown) => unknown) | null,
        ) =>
          target.then((val) => transform(val)).then(onFulfilled, onRejected);
      }
      if (prop === "catch") {
        return (onRejected?: ((reason: unknown) => unknown) | null) =>
          target.then((val) => transform(val)).catch(onRejected);
      }
      if (prop === "finally") {
        return (onFinally?: (() => void) | null) =>
          target.then((val) => transform(val)).finally(onFinally);
      }
      if (prop === "withResponse" && typeof target.withResponse === "function") {
        return () =>
          target.withResponse!().then((res) => ({
            ...res,
            data: transform(res.data),
          }));
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export function makeRejectedApiPromise(err: unknown): Promise<never> & {
  withResponse: () => Promise<never>;
  asResponse: () => Promise<never>;
} {
  const rejected = Promise.reject(err) as Promise<never> & {
    withResponse: () => Promise<never>;
    asResponse: () => Promise<never>;
  };
  rejected.withResponse = () => Promise.reject(err);
  rejected.asResponse = () => Promise.reject(err);
  return rejected;
}
