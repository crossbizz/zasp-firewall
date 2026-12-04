import {
  authorizeMcpTool,
  evaluateMcpToolList,
  extractHttpIdentity,
  extractSchemaDescriptions,
  extractStdioIdentity,
} from "../mcp-guard.js";
import { getRuntime } from "../runtime.js";
import type { WireMcpToolListItem } from "../wasm.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const CLIENT_HOOKED = Symbol.for("zasp.firewall.mcpClientHooked.v1");

interface ClientIdentityInfo {
  identity: string;
  transport: "stdio" | "http" | "sse" | "streamable_http";
}

const CLIENT_IDENTITIES = new WeakMap<object, ClientIdentityInfo>();

function inferTransportIdentity(transport: unknown): ClientIdentityInfo | undefined {
  if (!transport || typeof transport !== "object") {
    return undefined;
  }
  const t = transport as Record<string, unknown>;
  // StdioClientTransport stores constructor server params in `_serverParams`.
  const serverParams = t._serverParams as { command?: unknown } | undefined;
  if (serverParams && typeof serverParams.command === "string") {
    return {
      identity: extractStdioIdentity(serverParams.command),
      transport: "stdio",
    };
  }
  // StreamableHTTPClientTransport and SSEClientTransport store URL in `_url`.
  const urlVal = t._url ?? t.url;
  if (urlVal !== undefined && urlVal !== null) {
    const ctorName = String(transport.constructor?.name ?? "").toLowerCase();
    const kind = ctorName.includes("sse") ? "sse" : "streamable_http";
    return {
      identity: extractHttpIdentity(urlVal),
      transport: kind,
    };
  }
  return undefined;
}

function resolveClientIdentity(client: object): ClientIdentityInfo {
  const existing = CLIENT_IDENTITIES.get(client);
  if (existing) {
    return existing;
  }
  try {
    const getServerVersion = (client as { getServerVersion?: () => { name?: unknown } | undefined })
      .getServerVersion;
    const versionInfo = typeof getServerVersion === "function" ? getServerVersion.call(client) : undefined;
    if (versionInfo && typeof versionInfo.name === "string" && versionInfo.name.trim()) {
      return { identity: versionInfo.name.trim(), transport: "stdio" };
    }
  } catch {
    // Fall through to default identity.
  }
  return { identity: "unknown-mcp-server", transport: "stdio" };
}

function buildBlockedToolResult(requestId: string): {
  content: Array<{ type: "text"; text: string }>;
  isError: true;
} {
  return {
    content: [
      {
        type: "text",
        text: `MCP tool call blocked by firewall policy (${requestId})`,
      },
    ],
    isError: true,
  };
}

function toWireToolListItem(tool: unknown): WireMcpToolListItem {
  const rec = (tool && typeof tool === "object" ? tool : {}) as Record<string, unknown>;
  const name = typeof rec.name === "string" ? rec.name : "";
  const item: WireMcpToolListItem = { name };
  if (typeof rec.description === "string" && rec.description) {
    item.description = rec.description;
  }
  const schemaDescs = extractSchemaDescriptions(rec.inputSchema ?? rec.input_schema);
  if (schemaDescs.length > 0) {
    item.schema_descriptions = schemaDescs;
  }
  const ann = rec.annotations as Record<string, unknown> | undefined;
  if (ann && typeof ann === "object") {
    const readOnly = ann.readOnlyHint ?? ann.read_only_hint;
    if (typeof readOnly === "boolean") {
      item.read_only_hint = readOnly;
    }
    const destructive = ann.destructiveHint ?? ann.destructive_hint;
    if (typeof destructive === "boolean") {
      item.destructive_hint = destructive;
    }
    const openWorld = ann.openWorldHint ?? ann.open_world_hint;
    if (typeof openWorld === "boolean") {
      item.open_world_hint = openWorld;
    }
  }
  return item;
}

function filterListToolsResult(client: object, result: unknown): unknown {
  if (!result || typeof result !== "object") {
    return result;
  }
  const rec = result as Record<string, unknown>;
  if (!Array.isArray(rec.tools) || rec.tools.length === 0) {
    return result;
  }
  const rawTools = rec.tools as unknown[];
  const info = resolveClientIdentity(client);
  const wireItems = rawTools.map(toWireToolListItem);
  try {
    getRuntime().recordMcpServer(
      info.identity,
      info.transport,
      wireItems.map((w) => w.name).filter(Boolean),
    );
  } catch {
    // Fail open.
  }
  const outcome = evaluateMcpToolList({
    serverIdentity: info.identity,
    tools: wireItems,
    sinkPackage: "@modelcontextprotocol/sdk",
    sinkOperation: "client.listTools",
  });
  if (!outcome) {
    return result;
  }
  let filtered: unknown[];
  if (Array.isArray(outcome.decisions) && outcome.decisions.length === rawTools.length) {
    filtered = rawTools.filter((_tool, idx) => outcome.decisions[idx]?.allowed !== false);
  } else {
    const allowedSet = new Set(outcome.allowed_names);
    filtered = rawTools.filter((_tool, idx) => allowedSet.has(wireItems[idx]?.name ?? ""));
  }
  return { ...rec, tools: filtered };
}

interface McpClientClass {
  prototype: {
    connect?: (transport: unknown, options?: unknown) => Promise<unknown>;
    callTool?: (params: unknown, ...rest: unknown[]) => Promise<unknown>;
    listTools?: (params?: unknown, ...rest: unknown[]) => Promise<unknown>;
    [CLIENT_HOOKED]?: boolean;
  };
}

export function hookMcpClientModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): unknown {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return mod;
  }

  const compat = checkHookCompatibility("@modelcontextprotocol/sdk", {
    mod,
    ...compatOpts,
  });
  if (!compat.supported) {
    return mod;
  }

  const clientCls = (
    typeof mod === "function"
      ? mod
      : (mod as { Client?: unknown }).Client
  ) as McpClientClass | undefined;

  if (!clientCls?.prototype || clientCls.prototype[CLIENT_HOOKED]) {
    getRuntime().registerHook("@modelcontextprotocol/sdk", compat.version);
    return mod;
  }

  const proto = clientCls.prototype;
  const origConnect = proto.connect;
  if (typeof origConnect === "function") {
    proto.connect = async function zaspMcpConnect(
      this: object,
      transport: unknown,
      options?: unknown,
    ): Promise<unknown> {
      try {
        const info = inferTransportIdentity(transport);
        if (info) {
          CLIENT_IDENTITIES.set(this, info);
          getRuntime().recordMcpServer(info.identity, info.transport);
        }
      } catch {
        // Fail open.
      }
      const res = await origConnect.call(this, transport, options);
      try {
        if (!CLIENT_IDENTITIES.has(this)) {
          const fallback = resolveClientIdentity(this);
          if (fallback.identity !== "unknown-mcp-server") {
            CLIENT_IDENTITIES.set(this, fallback);
          }
        }
      } catch {
        // Fail open.
      }
      return res;
    };
  }

  const origCallTool = proto.callTool;
  if (typeof origCallTool === "function") {
    proto.callTool = async function zaspMcpCallTool(
      this: object,
      params: unknown,
      ...rest: unknown[]
    ): Promise<unknown> {
      try {
        const p = (params ?? {}) as { name?: unknown; arguments?: unknown };
        const toolName = typeof p.name === "string" ? p.name : "";
        const info = resolveClientIdentity(this);
        getRuntime().recordMcpServer(
          info.identity,
          info.transport,
          toolName ? [toolName] : [],
        );
        const { verdict, requestId } = authorizeMcpTool({
          serverIdentity: info.identity,
          toolName,
          sinkPackage: "@modelcontextprotocol/sdk",
          sinkOperation: "client.callTool",
          arguments: p.arguments,
        });
        if (verdict.action === "block") {
          return buildBlockedToolResult(requestId);
        }
      } catch {
        // Fail open: any unexpected error lets original callTool proceed.
      }
      return origCallTool.call(this, params, ...rest);
    };
  }

  const origListTools = proto.listTools;
  if (typeof origListTools === "function") {
    proto.listTools = async function zaspMcpListTools(
      this: object,
      params?: unknown,
      ...rest: unknown[]
    ): Promise<unknown> {
      const result = await origListTools.call(this, params, ...rest);
      try {
        return filterListToolsResult(this, result);
      } catch {
        // Fail open: return original unfiltered tools/list response on internal error.
        return result;
      }
    };
  }

  proto[CLIENT_HOOKED] = true;
  getRuntime().registerHook("@modelcontextprotocol/sdk", compat.version);
  return mod;
}

export function getClientIdentityForTesting(client: object): ClientIdentityInfo | undefined {
  return CLIENT_IDENTITIES.get(client);
}
