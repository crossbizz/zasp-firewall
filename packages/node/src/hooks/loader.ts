import moduleApi, { createRequire } from "node:module";
import { hookExpressModule } from "../middleware/express.js";
import {
  hookFastifyModule,
  installFastifyChannelHook,
} from "../middleware/fastify.js";
import { hookAnthropicModule } from "./anthropic.js";
import { hookBedrockModule } from "./bedrock.js";
import { hookBetterSqlite3Module } from "./better-sqlite3.js";
import { installChildProcessHook } from "./child-process.js";
import { installDnsHook } from "./dns.js";
import { installFetchHook } from "./fetch.js";
import { installFsHook } from "./fs.js";
import { hookMcpClientModule } from "./mcp-client.js";
import { hookMcpServerModule } from "./mcp-server.js";
import { hookMongodbModule } from "./mongodb.js";
import { hookMysql2Module } from "./mysql2.js";
import { installNetHook } from "./net.js";
import { hookOpenAIModule } from "./openai.js";
import { hookPgModule } from "./pg.js";
import { hookPrismaModule } from "./prisma.js";

const LOADER_INSTALLED = Symbol.for("zasp.firewall.nodeLoader.v1");
const ESM_HOOK_CB = Symbol.for("zasp.firewall.applyEsmHook.v1");

type TargetPackage =
  | "express"
  | "fastify"
  | "pg"
  | "mysql2"
  | "better-sqlite3"
  | "mongodb"
  | "@prisma/client"
  | "openai"
  | "@anthropic-ai/sdk"
  | "@aws-sdk/client-bedrock-runtime"
  | "@modelcontextprotocol/sdk/client"
  | "@modelcontextprotocol/sdk/server";

interface CjsModuleConstructor {
  _load: (request: string, parent: unknown, isMain: boolean) => unknown;
  _cache?: Record<string, { exports?: unknown }>;
}

function normalizePath(specifier: string): string {
  return specifier.replace(/\\/g, "/");
}

function matchTargetPackage(specifier: string): TargetPackage | undefined {
  const norm = normalizePath(specifier);
  if (
    norm === "express" ||
    norm.endsWith("/node_modules/express/index.js") ||
    norm.endsWith("/node_modules/express")
  ) {
    return "express";
  }
  if (
    norm === "fastify" ||
    norm.endsWith("/node_modules/fastify/fastify.js") ||
    norm.endsWith("/node_modules/fastify/index.js") ||
    norm.endsWith("/node_modules/fastify")
  ) {
    return "fastify";
  }
  if (
    norm === "pg" ||
    norm.endsWith("/node_modules/pg/lib/index.js") ||
    norm.endsWith("/node_modules/pg/index.js") ||
    norm.endsWith("/node_modules/pg")
  ) {
    return "pg";
  }
  if (
    norm === "mysql2" ||
    norm === "mysql2/promise" ||
    norm.endsWith("/node_modules/mysql2/index.js") ||
    norm.endsWith("/node_modules/mysql2/promise.js") ||
    norm.endsWith("/node_modules/mysql2")
  ) {
    return "mysql2";
  }
  if (
    norm === "better-sqlite3" ||
    norm.endsWith("/node_modules/better-sqlite3/lib/index.js") ||
    norm.endsWith("/node_modules/better-sqlite3/index.js") ||
    norm.endsWith("/node_modules/better-sqlite3")
  ) {
    return "better-sqlite3";
  }
  if (
    norm === "mongodb" ||
    norm.endsWith("/node_modules/mongodb/lib/index.js") ||
    norm.endsWith("/node_modules/mongodb/index.js") ||
    norm.endsWith("/node_modules/mongodb")
  ) {
    return "mongodb";
  }
  if (
    norm === "@prisma/client" ||
    norm === "@prisma/client/runtime/library.js" ||
    norm === "@prisma/client/runtime/client.js" ||
    norm === "@prisma/client/runtime/binary.js" ||
    norm.endsWith("/runtime/library.js") ||
    norm.endsWith("/runtime/client.js") ||
    norm.endsWith("/runtime/binary.js") ||
    norm.endsWith("/node_modules/@prisma/client/index.js") ||
    norm.endsWith("/node_modules/@prisma/client/default.js") ||
    norm.endsWith("/node_modules/.prisma/client/index.js") ||
    norm.endsWith("/node_modules/.prisma/client/default.js")
  ) {
    return "@prisma/client";
  }
  if (
    norm === "openai" ||
    norm.endsWith("/node_modules/openai/index.js") ||
    norm.endsWith("/node_modules/openai/index.mjs") ||
    norm.endsWith("/node_modules/openai")
  ) {
    return "openai";
  }
  if (
    norm === "@anthropic-ai/sdk" ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk/index.js") ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk/index.mjs") ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk")
  ) {
    return "@anthropic-ai/sdk";
  }
  if (
    norm === "@aws-sdk/client-bedrock-runtime" ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime/dist-cjs/index.js") ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime/dist-es/index.js") ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime")
  ) {
    return "@aws-sdk/client-bedrock-runtime";
  }
  if (
    norm === "@modelcontextprotocol/sdk/client/index.js" ||
    norm === "@modelcontextprotocol/sdk/client" ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/client/index.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js")
  ) {
    return "@modelcontextprotocol/sdk/client";
  }
  if (
    norm === "@modelcontextprotocol/sdk/server/mcp.js" ||
    norm === "@modelcontextprotocol/sdk/server/index.js" ||
    norm === "@modelcontextprotocol/sdk/server" ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/server/mcp.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/server/index.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")
  ) {
    return "@modelcontextprotocol/sdk/server";
  }
  return undefined;
}

function applyHook(
  pkg: TargetPackage,
  exportsObj: unknown,
  resolvedPath?: string,
): unknown {
  const opts = resolvedPath ? { resolvedPath } : {};
  try {
    switch (pkg) {
      case "express":
        hookExpressModule(exportsObj, opts);
        return exportsObj;
      case "fastify":
        return hookFastifyModule(exportsObj, opts);
      case "pg":
        hookPgModule(exportsObj, opts);
        return exportsObj;
      case "mysql2":
        hookMysql2Module(exportsObj, opts);
        return exportsObj;
      case "better-sqlite3":
        hookBetterSqlite3Module(exportsObj, opts);
        return exportsObj;
      case "mongodb":
        hookMongodbModule(exportsObj, opts);
        return exportsObj;
      case "@prisma/client":
        return hookPrismaModule(exportsObj, opts);
      case "openai":
        hookOpenAIModule(exportsObj, opts);
        return exportsObj;
      case "@anthropic-ai/sdk":
        hookAnthropicModule(exportsObj, opts);
        return exportsObj;
      case "@aws-sdk/client-bedrock-runtime":
        hookBedrockModule(exportsObj, opts);
        return exportsObj;
      case "@modelcontextprotocol/sdk/client":
        hookMcpClientModule(exportsObj, opts);
        return exportsObj;
      case "@modelcontextprotocol/sdk/server":
        hookMcpServerModule(exportsObj, opts);
        return exportsObj;
    }
  } catch {
    // Fail open: hook failure must never break loading host modules.
    return exportsObj;
  }
}

function hookAlreadyLoadedCache(cjsModule: CjsModuleConstructor): void {
  const cache = cjsModule._cache;
  if (!cache) {
    return;
  }
  for (const [filename, mod] of Object.entries(cache)) {
    const target = matchTargetPackage(filename);
    if (target && mod?.exports) {
      mod.exports = applyHook(target, mod.exports, filename);
    }
  }
}

function installCjsLoadHook(): void {
  const req = createRequire(import.meta.url);
  const cjsModule = req("node:module") as CjsModuleConstructor;

  hookAlreadyLoadedCache(cjsModule);

  const origLoad = cjsModule._load;
  cjsModule._load = function zaspModuleLoad(
    this: unknown,
    request: string,
    parent: unknown,
    isMain: boolean,
  ): unknown {
    const exported = origLoad.call(this, request, parent, isMain);
    const target = matchTargetPackage(request);
    if (target) {
      const resolvedPath = request.includes("/") || request.includes("\\") ? request : undefined;
      return applyHook(target, exported, resolvedPath);
    }
    return exported;
  };
}

function installEsmRegisterHooks(): void {
  const maybeRegisterHooks = (
    moduleApi as unknown as {
      registerHooks?: (hooks: {
        load?: (
          url: string,
          context: Record<string, unknown>,
          nextLoad: (url: string, context?: Record<string, unknown>) => unknown,
        ) => unknown;
      }) => void;
    }
  ).registerHooks;

  if (typeof maybeRegisterHooks !== "function") {
    return;
  }

  // Node 22.15+ synchronous ESM hook registry: auto-hooks dual ESM SDK entrypoints.
  (globalThis as Record<symbol, unknown>)[ESM_HOOK_CB] = (
    pkg: TargetPackage,
    exportsObj: unknown,
    urlStr?: string,
  ) => {
    let resolvedPath: string | undefined;
    if (urlStr?.startsWith("file://")) {
      try {
        resolvedPath = new URL(urlStr).pathname;
      } catch {
        resolvedPath = undefined;
      }
    }
    applyHook(pkg, exportsObj, resolvedPath);
  };

  maybeRegisterHooks({
    load(url, context, nextLoad) {
      const result = nextLoad(url, context) as {
        source?: string | Uint8Array;
        format?: string;
      };
      if (result && result.format === "module" && result.source) {
        const norm = normalizePath(url);
        if (norm.endsWith("/node_modules/openai/client.mjs")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("openai", { OpenAI }, ${JSON.stringify(url)});\n`,
          };
        }
        if (norm.endsWith("/node_modules/@anthropic-ai/sdk/client.mjs")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("@anthropic-ai/sdk", { Anthropic }, ${JSON.stringify(url)});\n`,
          };
        }
        if (norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime/dist-es/BedrockRuntimeClient.js")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("@aws-sdk/client-bedrock-runtime", { BedrockRuntimeClient }, ${JSON.stringify(url)});\n`,
          };
        }
        if (norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("@modelcontextprotocol/sdk/client", { Client }, ${JSON.stringify(url)});\n`,
          };
        }
        if (norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("@modelcontextprotocol/sdk/server", { McpServer }, ${JSON.stringify(url)});\n`,
          };
        }
        if (norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")) {
          const text =
            typeof result.source === "string"
              ? result.source
              : Buffer.from(result.source).toString("utf8");
          return {
            ...result,
            source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.("@modelcontextprotocol/sdk/server", { Server }, ${JSON.stringify(url)});\n`,
          };
        }
      }
      return result;
    },
  });
}

function installBuiltinHooks(): void {
  const installers = [
    installChildProcessHook,
    installFsHook,
    installDnsHook,
    installNetHook,
    installFetchHook,
    installFastifyChannelHook,
  ];
  for (const install of installers) {
    try {
      install();
    } catch {
      // Fail open: each hook installs independently.
    }
  }
}

export function installNodeModuleHooks(): void {
  const g = globalThis as Record<symbol, unknown>;
  if (g[LOADER_INSTALLED]) {
    // Still scan require.cache in case a module was loaded before a repeat protect() call.
    try {
      const req = createRequire(import.meta.url);
      hookAlreadyLoadedCache(req("node:module") as CjsModuleConstructor);
    } catch {
      // Fail open.
    }
    installBuiltinHooks();
    return;
  }
  g[LOADER_INSTALLED] = true;

  try {
    installCjsLoadHook();
  } catch {
    // Fail open.
  }
  try {
    installEsmRegisterHooks();
  } catch {
    // Fail open.
  }
  installBuiltinHooks();
}
