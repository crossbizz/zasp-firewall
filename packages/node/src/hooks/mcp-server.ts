import { authorizeMcpTool } from "../mcp-guard.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const SERVER_PROTO_HOOKED = Symbol.for("zasp.firewall.mcpServerProtoHooked.v1");
const MCP_SERVER_PROTO_HOOKED = Symbol.for("zasp.firewall.mcpHighServerHooked.v1");
const TOOLS_CALL_HANDLER_WRAPPED = Symbol.for("zasp.firewall.mcpToolsCallWrapped.v1");

interface RegisteredToolMeta {
  annotations?: {
    readOnlyHint?: unknown;
    destructiveHint?: unknown;
    openWorldHint?: unknown;
  };
}

interface LowLevelServerLike {
  _serverInfo?: { name?: unknown };
  _requestHandlers?: Map<string, (request: unknown, extra: unknown) => Promise<unknown>>;
  setRequestHandler?: (schema: unknown, handler: unknown) => unknown;
}

interface McpServerLike {
  server?: LowLevelServerLike;
  _registeredTools?: Record<string, RegisteredToolMeta | undefined>;
  setToolRequestHandlers?: () => void;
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

function resolveServerIdentity(server: LowLevelServerLike): string {
  const raw = server._serverInfo?.name;
  if (typeof raw === "string" && raw.trim()) {
    return raw.trim();
  }
  return "local-mcp-server";
}

function wrapToolsCallHandler(
  server: LowLevelServerLike,
  registeredTools?: Record<string, RegisteredToolMeta | undefined>,
): void {
  const handlers = server._requestHandlers;
  if (!(handlers instanceof Map)) {
    return;
  }
  const existing = handlers.get("tools/call") as
    | (((request: unknown, extra: unknown) => Promise<unknown>) & {
        [TOOLS_CALL_HANDLER_WRAPPED]?: boolean;
      })
    | undefined;
  if (typeof existing !== "function" || existing[TOOLS_CALL_HANDLER_WRAPPED]) {
    return;
  }

  const wrapped = async function zaspMcpServerToolsCall(
    request: unknown,
    extra: unknown,
  ): Promise<unknown> {
    try {
      const req = (request && typeof request === "object" ? request : {}) as {
        params?: { name?: unknown; arguments?: unknown };
      };
      const toolName = typeof req.params?.name === "string" ? req.params.name : "";
      const serverIdentity = resolveServerIdentity(server);
      getRuntime().recordMcpServer(
        serverIdentity,
        "http",
        toolName ? [toolName] : [],
      );
      const ann = registeredTools?.[toolName]?.annotations;
      const { verdict, requestId } = authorizeMcpTool({
        serverIdentity,
        toolName,
        sinkPackage: "@modelcontextprotocol/sdk",
        sinkOperation: "server.callTool",
        arguments: req.params?.arguments,
        readOnlyHint: typeof ann?.readOnlyHint === "boolean" ? ann.readOnlyHint : undefined,
        destructiveHint:
          typeof ann?.destructiveHint === "boolean" ? ann.destructiveHint : undefined,
        openWorldHint: typeof ann?.openWorldHint === "boolean" ? ann.openWorldHint : undefined,
      });
      if (verdict.action === "block") {
        return buildBlockedToolResult(requestId);
      }
    } catch {
      // Fail open: execute original server tool handler on internal error.
    }
    return existing(request, extra);
  };
  (wrapped as { [TOOLS_CALL_HANDLER_WRAPPED]?: boolean })[TOOLS_CALL_HANDLER_WRAPPED] = true;
  handlers.set("tools/call", wrapped);
}

interface LowLevelServerClass {
  prototype: LowLevelServerLike & { [SERVER_PROTO_HOOKED]?: boolean };
}

interface McpServerClass {
  prototype: McpServerLike & { [MCP_SERVER_PROTO_HOOKED]?: boolean };
}

function patchLowLevelServerClass(serverCls: LowLevelServerClass | undefined): void {
  if (!serverCls?.prototype || serverCls.prototype[SERVER_PROTO_HOOKED]) {
    return;
  }
  const proto = serverCls.prototype;
  const origSet = proto.setRequestHandler;
  if (typeof origSet === "function") {
    proto.setRequestHandler = function zaspSetRequestHandler(
      this: LowLevelServerLike,
      schema: unknown,
      handler: unknown,
    ): unknown {
      const res = origSet.call(this, schema, handler);
      try {
        wrapToolsCallHandler(this);
      } catch {
        // Fail open.
      }
      return res;
    };
  }
  proto[SERVER_PROTO_HOOKED] = true;
}

function patchMcpServerClass(mcpServerCls: McpServerClass | undefined): void {
  if (!mcpServerCls?.prototype || mcpServerCls.prototype[MCP_SERVER_PROTO_HOOKED]) {
    return;
  }
  const proto = mcpServerCls.prototype;
  const origSetToolHandlers = proto.setToolRequestHandlers;
  if (typeof origSetToolHandlers === "function") {
    proto.setToolRequestHandlers = function zaspSetToolRequestHandlers(
      this: McpServerLike,
    ): void {
      origSetToolHandlers.call(this);
      try {
        if (this.server) {
          wrapToolsCallHandler(this.server, this._registeredTools);
        }
      } catch {
        // Fail open.
      }
    };
  }
  proto[MCP_SERVER_PROTO_HOOKED] = true;
}

export function hookMcpServerModule(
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

  const record = mod as {
    McpServer?: McpServerClass;
    Server?: LowLevelServerClass;
  };
  patchMcpServerClass(record.McpServer);
  patchLowLevelServerClass(record.Server);

  getRuntime().registerHook("@modelcontextprotocol/sdk", compat.version);
  return mod;
}
