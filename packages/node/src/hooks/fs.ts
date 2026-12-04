import moduleApi, { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { getRequestContext, isBypassingHooks } from "../context.js";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.fs.hooked.v1");
let inFsDepth = 0;

const SYNC_METHODS = [
  "readFileSync",
  "writeFileSync",
  "appendFileSync",
  "openSync",
  "createReadStream",
  "createWriteStream",
  "unlinkSync",
  "rmSync",
  "statSync",
  "accessSync",
  "readdirSync",
] as const;

const CALLBACK_METHODS = [
  "readFile",
  "writeFile",
  "appendFile",
  "open",
  "unlink",
  "rm",
  "stat",
  "access",
  "readdir",
] as const;

const PROMISE_METHODS = [
  "readFile",
  "writeFile",
  "appendFile",
  "open",
  "unlink",
  "rm",
  "stat",
  "access",
  "readdir",
] as const;

function extractPathString(arg: unknown): string | undefined {
  if (typeof arg === "string") {
    return arg;
  }
  if (Buffer.isBuffer(arg)) {
    return arg.toString("utf8");
  }
  if (arg instanceof URL) {
    try {
      return fileURLToPath(arg);
    } catch {
      return arg.pathname;
    }
  }
  // Numeric file descriptors or FileHandle objects are already open; skip path check.
  return undefined;
}

function checkFsPath(op: string, pathArg: unknown): void {
  if (isBypassingHooks() || inFsDepth > 0 || !getRequestContext()) {
    return;
  }
  const target = extractPathString(pathArg);
  if (!target) {
    return;
  }
  checkSink({
    sinkKind: "path",
    sinkPackage: "fs",
    sinkOperation: op,
    payload: target,
    dialect: process.platform === "win32" ? "windows" : "posix",
  });
}

function invokeGuarded<T>(fn: () => T): T {
  inFsDepth += 1;
  try {
    return fn();
  } finally {
    inFsDepth -= 1;
  }
}

export function installFsHook(): void {
  const req = createRequire(import.meta.url);
  const fsMod = req("node:fs") as Record<string | symbol, unknown>;
  if (fsMod[HOOKED_KEY]) {
    return;
  }

  for (const method of SYNC_METHODS) {
    const orig = fsMod[method];
    if (typeof orig !== "function") {
      continue;
    }
    fsMod[method] = function zaspFsSync(this: unknown, ...args: unknown[]): unknown {
      checkFsPath(method, args[0]);
      return invokeGuarded(() => (orig as (...a: unknown[]) => unknown).apply(this, args));
    };
  }

  for (const method of CALLBACK_METHODS) {
    const orig = fsMod[method];
    if (typeof orig !== "function") {
      continue;
    }
    fsMod[method] = function zaspFsCallback(this: unknown, ...args: unknown[]): unknown {
      try {
        checkFsPath(method, args[0]);
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          const last = args[args.length - 1];
          if (typeof last === "function") {
            (last as (e: unknown) => void)(err);
            return undefined;
          }
          throw err;
        }
      }
      return invokeGuarded(() => (orig as (...a: unknown[]) => unknown).apply(this, args));
    };
  }

  const promisesObj = fsMod.promises as Record<string, unknown> | undefined;
  if (promisesObj && typeof promisesObj === "object") {
    for (const method of PROMISE_METHODS) {
      const orig = promisesObj[method];
      if (typeof orig !== "function") {
        continue;
      }
      const op = `promises.${method}`;
      promisesObj[method] = function zaspFsPromise(this: unknown, ...args: unknown[]): unknown {
        try {
          checkFsPath(op, args[0]);
        } catch (err) {
          if (isFirewallBlockedError(err)) {
            return Promise.reject(err);
          }
        }
        return invokeGuarded(() => (orig as (...a: unknown[]) => unknown).apply(this, args));
      };
    }
  }

  fsMod[HOOKED_KEY] = true;
  if (typeof moduleApi.syncBuiltinESMExports === "function") {
    moduleApi.syncBuiltinESMExports();
  }
  getRuntime().registerHook("fs", process.versions.node);
}
