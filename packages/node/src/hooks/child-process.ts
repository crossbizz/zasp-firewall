import moduleApi, { createRequire } from "node:module";
import { getRequestContext, isBypassingHooks } from "../context.js";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.childProcess.hooked.v1");
let inChildProcessDepth = 0;

interface ChildProcessModuleLike {
  exec: (...args: unknown[]) => unknown;
  execSync: (...args: unknown[]) => unknown;
  execFile: (...args: unknown[]) => unknown;
  execFileSync: (...args: unknown[]) => unknown;
  spawn: (...args: unknown[]) => unknown;
  spawnSync: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface ExecOptionsLike {
  shell?: boolean | string;
}

function defaultShellDialect(shellOpt?: boolean | string): string {
  if (typeof shellOpt === "string") {
    const lower = shellOpt.toLowerCase();
    if (lower.includes("powershell") || lower.includes("pwsh")) {
      return "powershell";
    }
    if (lower.includes("cmd")) {
      return "cmd";
    }
    if (lower.includes("bash")) {
      return "bash";
    }
    return "sh";
  }
  return process.platform === "win32" ? "cmd" : "sh";
}

function parseFileArgsOptions(
  file: unknown,
  rawArgs: unknown[],
): { argv: string[]; options: ExecOptionsLike | undefined } {
  const fileStr = String(file ?? "");
  let argsList: string[] = [];
  let options: ExecOptionsLike | undefined;

  if (Array.isArray(rawArgs[0])) {
    argsList = rawArgs[0].map((v) => String(v));
    if (rawArgs[1] && typeof rawArgs[1] === "object") {
      options = rawArgs[1] as ExecOptionsLike;
    }
  } else if (rawArgs[0] && typeof rawArgs[0] === "object") {
    options = rawArgs[0] as ExecOptionsLike;
  }

  return { argv: [fileStr, ...argsList], options };
}

function extractCallback(args: unknown[]): ((err: unknown, stdout?: string, stderr?: string) => void) | undefined {
  const last = args[args.length - 1];
  return typeof last === "function"
    ? (last as (err: unknown, stdout?: string, stderr?: string) => void)
    : undefined;
}

function runShellCheck(
  op: string,
  command: string,
  shellOpt?: boolean | string,
): void {
  checkSink({
    sinkKind: "shell",
    sinkPackage: "child_process",
    sinkOperation: op,
    payload: command,
    dialect: defaultShellDialect(shellOpt),
  });
}

function runArgvOrShellCheck(
  op: string,
  file: unknown,
  rest: unknown[],
): void {
  const { argv, options } = parseFileArgsOptions(file, rest);
  if (argv.length === 0) {
    return;
  }
  if (options?.shell) {
    runShellCheck(op, argv.join(" "), options.shell);
    return;
  }
  checkSink({
    sinkKind: "shell",
    sinkPackage: "child_process",
    sinkOperation: op,
    payload: argv.join(" "),
    dialect: "argv",
    argv,
  });
}

function invokeGuarded<T>(fn: () => T): T {
  inChildProcessDepth += 1;
  try {
    return fn();
  } finally {
    inChildProcessDepth -= 1;
  }
}

export function installChildProcessHook(): void {
  const req = createRequire(import.meta.url);
  const cp = req("node:child_process") as ChildProcessModuleLike;
  if (cp[HOOKED_KEY]) {
    return;
  }

  const origExec = cp.exec;
  cp.exec = function zaspExec(this: unknown, command: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      const opts = rest[0] && typeof rest[0] === "object" ? (rest[0] as ExecOptionsLike) : undefined;
      try {
        runShellCheck("exec", String(command ?? ""), opts?.shell);
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          const cb = extractCallback(rest);
          if (cb) {
            cb(err, "", "");
            return undefined;
          }
          throw err;
        }
      }
    }
    return invokeGuarded(() => origExec.call(this, command, ...rest));
  };

  const origExecSync = cp.execSync;
  cp.execSync = function zaspExecSync(this: unknown, command: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      const opts = rest[0] && typeof rest[0] === "object" ? (rest[0] as ExecOptionsLike) : undefined;
      runShellCheck("execSync", String(command ?? ""), opts?.shell);
    }
    return invokeGuarded(() => origExecSync.call(this, command, ...rest));
  };

  const origExecFile = cp.execFile;
  cp.execFile = function zaspExecFile(this: unknown, file: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      try {
        runArgvOrShellCheck("execFile", file, rest);
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          const cb = extractCallback(rest);
          if (cb) {
            cb(err, "", "");
            return undefined;
          }
          throw err;
        }
      }
    }
    return invokeGuarded(() => origExecFile.call(this, file, ...rest));
  };

  const origExecFileSync = cp.execFileSync;
  cp.execFileSync = function zaspExecFileSync(this: unknown, file: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      runArgvOrShellCheck("execFileSync", file, rest);
    }
    return invokeGuarded(() => origExecFileSync.call(this, file, ...rest));
  };

  const origSpawn = cp.spawn;
  cp.spawn = function zaspSpawn(this: unknown, command: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      runArgvOrShellCheck("spawn", command, rest);
    }
    return invokeGuarded(() => origSpawn.call(this, command, ...rest));
  };

  const origSpawnSync = cp.spawnSync;
  cp.spawnSync = function zaspSpawnSync(this: unknown, command: unknown, ...rest: unknown[]): unknown {
    if (!isBypassingHooks() && inChildProcessDepth === 0 && getRequestContext()) {
      runArgvOrShellCheck("spawnSync", command, rest);
    }
    return invokeGuarded(() => origSpawnSync.call(this, command, ...rest));
  };

  cp[HOOKED_KEY] = true;
  if (typeof moduleApi.syncBuiltinESMExports === "function") {
    moduleApi.syncBuiltinESMExports();
  }
  getRuntime().registerHook("child_process", process.versions.node);
}
