import { checkSink } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import { isInPrismaRawQuery } from "./prisma.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.betterSqlite3.hooked.v1");

interface BetterSqliteProtoLike {
  prepare?: (sql: unknown, ...rest: unknown[]) => unknown;
  exec?: (sql: unknown, ...rest: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

export function hookBetterSqlite3Module(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): void {
  const ctor =
    typeof mod === "function"
      ? (mod as { prototype?: BetterSqliteProtoLike })
      : mod && typeof mod === "object" && typeof (mod as { default?: unknown }).default === "function"
        ? ((mod as { default: { prototype?: BetterSqliteProtoLike } }).default)
        : undefined;

  const proto = ctor?.prototype;
  if (!proto || proto[HOOKED_KEY]) {
    return;
  }
  const compat = checkHookCompatibility("better-sqlite3", { ...compatOpts, mod });
  if (!compat.supported) {
    return;
  }

  let patched = false;
  for (const method of ["prepare", "exec"] as const) {
    const orig = proto[method];
    if (typeof orig !== "function") {
      continue;
    }
    const op = `database.${method}`;
    proto[method] = function zaspWrappedBetterSqlite3(
      this: unknown,
      sql: unknown,
      ...rest: unknown[]
    ): unknown {
      if (!isInPrismaRawQuery() && typeof sql === "string" && sql.length > 0) {
        checkSink({
          sinkKind: "sql",
          sinkPackage: "better-sqlite3",
          sinkOperation: op,
          payload: sql,
          dialect: "sqlite",
        });
      }
      return orig.call(this, sql, ...rest);
    };
    patched = true;
  }

  proto[HOOKED_KEY] = true;
  if (patched) {
    getRuntime().registerHook("better-sqlite3", compat.version);
  }
}
