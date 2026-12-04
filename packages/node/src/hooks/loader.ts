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
import { hookGoogleGenAIModule } from "./google-genai.js";
import { hookLangChainToolsModule } from "./langchain.js";
import {
  ESM_HOOK_RULES,
  type TargetPackage,
  matchTargetPackage,
  normalizePath,
} from "./loader-targets.js";
import { hookMcpClientModule } from "./mcp-client.js";
import { hookMcpServerModule } from "./mcp-server.js";
import { hookMistralModule } from "./mistral.js";
import { hookMongodbModule } from "./mongodb.js";
import { hookMysql2Module } from "./mysql2.js";
import { installNetHook } from "./net.js";
import { hookOpenAIModule } from "./openai.js";
import { hookPgModule } from "./pg.js";
import { hookPrismaModule } from "./prisma.js";

const LOADER_INSTALLED = Symbol.for("zasp.firewall.nodeLoader.v1");
const ESM_HOOK_CB = Symbol.for("zasp.firewall.applyEsmHook.v1");

interface CjsModuleConstructor {
  _load: (request: string, parent: unknown, isMain: boolean) => unknown;
  _cache?: Record<string, { exports?: unknown }>;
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
      case "@google/genai":
        hookGoogleGenAIModule(exportsObj, opts);
        return exportsObj;
      case "@mistralai/mistralai":
        hookMistralModule(exportsObj, opts);
        return exportsObj;
      case "@langchain/core/tools":
        hookLangChainToolsModule(exportsObj, opts);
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
      const resolvedPath =
        request.includes("/") || request.includes("\\") ? request : undefined;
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
        for (const rule of ESM_HOOK_RULES) {
          if (norm.endsWith(rule.suffix)) {
            const text =
              typeof result.source === "string"
                ? result.source
                : Buffer.from(result.source).toString("utf8");
            return {
              ...result,
              source: `${text}\nglobalThis[Symbol.for("zasp.firewall.applyEsmHook.v1")]?.(${JSON.stringify(rule.pkg)}, ${rule.exportExpr}, ${JSON.stringify(url)});\n`,
            };
          }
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
