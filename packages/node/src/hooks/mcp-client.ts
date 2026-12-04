import {
  authorizeMcpTool,
  extractHttpIdentity,
  extractStdioIdentity,
} from "../mcp-guard.js";
import { getRuntime } from "../runtime.js";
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

interface McpClientClass {
  prototype: {
    connect?: (transport: unknown, options?: unknown) => Promise<unknown>;
    callTool?: (params: unknown, ...rest: unknown[]) => Promise<unknown>;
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

  proto[CLIENT_HOOKED] = true;
  getRuntime().registerHook("@modelcontextprotocol/sdk", compat.version);
  return mod;
}

export function getClientIdentityForTesting(client: object): ClientIdentityInfo | undefined {
  return CLIENT_IDENTITIES.get(client);
}
