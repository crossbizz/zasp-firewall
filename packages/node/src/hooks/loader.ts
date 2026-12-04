import moduleApi, { createRequire } from "node:module";
import { hookExpressModule } from "../middleware/express.js";
import {
  hookFastifyModule,
  installFastifyChannelHook,
} from "../middleware/fastify.js";
import { hookBetterSqlite3Module } from "./better-sqlite3.js";
import { installChildProcessHook } from "./child-process.js";
import { installDnsHook } from "./dns.js";
import { installFetchHook } from "./fetch.js";
import { installFsHook } from "./fs.js";
import { hookMysql2Module } from "./mysql2.js";
import { installNetHook } from "./net.js";
import { hookPgModule } from "./pg.js";

const LOADER_INSTALLED = Symbol.for("zasp.firewall.nodeLoader.v1");

type TargetPackage =
  | "express"
  | "fastify"
  | "pg"
  | "mysql2"
  | "better-sqlite3";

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

  // Node 22.15+ synchronous ESM hook registry: observes pure ESM loads without breaking CJS.
  maybeRegisterHooks({
    load(url, context, nextLoad) {
      return nextLoad(url, context);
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
