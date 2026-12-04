import { AsyncLocalStorage } from "node:async_hooks";
import { FirewallBlockedError } from "../errors.js";
import { isFirewallBlockedError } from "../fail-open.js";
import { type GuardrailDirection, scanText } from "../guardrail-scan.js";
import { authorizeMcpTool } from "../mcp-guard.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.langchain.hooked.v1");
const IN_LANGCHAIN_TOOL = new AsyncLocalStorage<boolean>();

interface ToolProtoLike {
  invoke?: (...args: unknown[]) => unknown;
  call?: (...args: unknown[]) => unknown;
  _call?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface LangChainToolsExportLike {
  StructuredTool?: { prototype?: ToolProtoLike };
  Tool?: { prototype?: ToolProtoLike };
  DynamicTool?: { prototype?: ToolProtoLike };
  DynamicStructuredTool?: { prototype?: ToolProtoLike };
  default?: LangChainToolsExportLike;
}

function scanValue(
  value: unknown,
  direction: GuardrailDirection,
  sinkOperation: string,
  toolName: string,
  depth = 0,
): unknown {
  if (depth > 8 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return scanText({
      direction,
      text: value,
      sinkPackage: "@langchain/core",
      sinkOperation,
      provider: "langchain",
      model: toolName,
    }).text;
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      scanValue(item, direction, sinkOperation, toolName, depth + 1),
    );
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (rec.type === "tool_call" && "args" in rec) {
      return {
        ...rec,
        args: scanValue(rec.args, direction, sinkOperation, toolName, depth + 1),
      };
    }
    const proto = Object.getPrototypeOf(value);
    if (proto === Object.prototype || proto === null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rec)) {
        out[k] = scanValue(v, direction, sinkOperation, toolName, depth + 1);
      }
      return out;
    }
    if (typeof rec.content === "string" || Array.isArray(rec.content)) {
      rec.content = scanValue(
        rec.content,
        direction,
        sinkOperation,
        toolName,
        depth + 1,
      );
      return value;
    }
  }
  return value;
}

function getToolName(instance: unknown): string {
  if (instance && typeof instance === "object") {
    const name = (instance as { name?: unknown }).name;
    if (typeof name === "string" && name.trim()) {
      return name;
    }
    const ctorName = (instance as { constructor?: { name?: string } })
      .constructor?.name;
    if (ctorName) {
      return ctorName;
    }
  }
  return "langchain_tool";
}

function authorizeLangChainTool(instance: unknown, operation: string): string {
  const toolName = getToolName(instance);
  const rawDesc =
    instance && typeof instance === "object"
      ? (instance as { description?: unknown }).description
      : undefined;
  const { verdict, requestId } = authorizeMcpTool({
    serverIdentity: "langchain",
    toolName,
    sinkPackage: "@langchain/core",
    sinkOperation: `server.langchain.${operation}`,
    toolDescription: typeof rawDesc === "string" ? rawDesc : undefined,
    arguments: undefined,
  });
  if (verdict.action === "block") {
    throw new FirewallBlockedError(
      verdict.rule_id ?? "mcp.tool_role_denied",
      requestId,
    );
  }
  return toolName;
}

function wrapAsyncMethod(
  proto: ToolProtoLike,
  methodName: "invoke" | "call" | "_call",
): void {
  if (!Object.prototype.hasOwnProperty.call(proto, methodName)) {
    return;
  }
  const orig = proto[methodName];
  if (typeof orig !== "function") {
    return;
  }
  if ((orig as unknown as Record<symbol, unknown>)[HOOKED_KEY]) {
    return;
  }

  const wrapped = async function zaspWrappedLangChainTool(
    this: unknown,
    ...args: unknown[]
  ): Promise<unknown> {
    if (IN_LANGCHAIN_TOOL.getStore()) {
      return orig.apply(this, args);
    }

    return IN_LANGCHAIN_TOOL.run(true, async () => {
      let toolName = getToolName(this);
      let safeArgs = args;
      try {
        toolName = authorizeLangChainTool(this, methodName);
        if (args.length > 0) {
          const safeInput = scanValue(
            args[0],
            "input",
            `tool.${methodName}.input`,
            toolName,
          );
          safeArgs = [safeInput, ...args.slice(1)];
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        safeArgs = args;
      }

      const result = await orig.apply(this, safeArgs);
      try {
        return scanValue(
          result,
          "tool_result",
          `tool.${methodName}.output`,
          toolName,
        );
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          throw err;
        }
        return result;
      }
    });
  };

  (wrapped as unknown as Record<symbol, unknown>)[HOOKED_KEY] = true;
  proto[methodName] = wrapped;
}

function wrapToolProto(proto: ToolProtoLike | undefined): boolean {
  if (!proto) {
    return false;
  }
  if (proto[HOOKED_KEY]) {
    return true;
  }
  wrapAsyncMethod(proto, "invoke");
  wrapAsyncMethod(proto, "call");
  wrapAsyncMethod(proto, "_call");
  proto[HOOKED_KEY] = true;
  return true;
}

export function hookLangChainToolsModule(
  mod: unknown,
  opts: HookCompatCheckOptions = {},
): boolean {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return false;
  }
  const compat = checkHookCompatibility("@langchain/core", { ...opts, mod });
  if (!compat.supported) {
    return false;
  }

  const root = mod as LangChainToolsExportLike;
  const targets = [
    root.StructuredTool ?? root.default?.StructuredTool,
    root.Tool ?? root.default?.Tool,
    root.DynamicTool ?? root.default?.DynamicTool,
    root.DynamicStructuredTool ?? root.default?.DynamicStructuredTool,
  ];

  let hooked = false;
  for (const ctor of targets) {
    if (wrapToolProto(ctor?.prototype)) {
      hooked = true;
    }
  }
  if (!hooked) {
    return false;
  }

  getRuntime().registerHook("@langchain/core", compat.version);
  return true;
}
