import moduleApi, { createRequire } from "node:module";
import { hookExpressModule } from "../middleware/express.js";
import { hookPgModule } from "./pg.js";

const LOADER_INSTALLED = Symbol.for("zasp.firewall.nodeLoader.v1");

interface CjsModuleConstructor {
  _load: (request: string, parent: unknown, isMain: boolean) => unknown;
  _cache?: Record<string, { exports?: unknown }>;
}

function normalizePath(specifier: string): string {
  return specifier.replace(/\\/g, "/");
}

function matchTargetPackage(specifier: string): "express" | "pg" | undefined {
  const norm = normalizePath(specifier);
  if (
    norm === "express" ||
    norm.endsWith("/node_modules/express/index.js") ||
    norm.endsWith("/node_modules/express")
  ) {
    return "express";
  }
  if (
    norm === "pg" ||
    norm.endsWith("/node_modules/pg/lib/index.js") ||
    norm.endsWith("/node_modules/pg/index.js") ||
    norm.endsWith("/node_modules/pg")
  ) {
    return "pg";
  }
  return undefined;
}

function applyHook(pkg: "express" | "pg", exportsObj: unknown): void {
  try {
    if (pkg === "express") {
      hookExpressModule(exportsObj);
    } else if (pkg === "pg") {
      hookPgModule(exportsObj);
    }
  } catch {
    // Fail open: hook failure must never break loading host modules.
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
      applyHook(target, mod.exports);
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
      applyHook(target, exported);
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

export function installNodeModuleHooks(): void {
  const g = globalThis as Record<symbol, unknown>;
  if (g[LOADER_INSTALLED]) {
    // Still scan require.cache in case a module was loaded before a repeat protect() call.
    try {
      const req = createRequire(import.meta.url);
      hookAlreadyLoadedCache(req("node:module") as CjsModuleConstructor);
    } catch {
      return;
    }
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
}
