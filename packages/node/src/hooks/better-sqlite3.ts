import { checkSink } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import { checkTenantIdor, normalizeSqlParams } from "../tenant-idor.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import { isInPrismaRawQuery } from "./prisma.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.betterSqlite3.hooked.v1");
const STMT_HOOKED_KEY = Symbol.for("zasp.firewall.betterSqlite3.stmtHooked.v1");

interface BetterSqliteStmtLike {
  all?: (...args: unknown[]) => unknown;
  get?: (...args: unknown[]) => unknown;
  run?: (...args: unknown[]) => unknown;
  iterate?: (...args: unknown[]) => unknown;
  [STMT_HOOKED_KEY]?: boolean;
}

function wrapStatementForTenantIdor(stmt: unknown, sql: string): unknown {
  if (!stmt || typeof stmt !== "object") {
    return stmt;
  }
  const s = stmt as BetterSqliteStmtLike;
  if (s[STMT_HOOKED_KEY]) {
    return stmt;
  }
  for (const m of ["all", "get", "run", "iterate"] as const) {
    const origFn = s[m];
    if (typeof origFn !== "function") {
      continue;
    }
    const op = `statement.${m}`;
    s[m] = function zaspWrappedBetterSqliteStmt(this: unknown, ...execArgs: unknown[]): unknown {
      if (!isInPrismaRawQuery() && getRuntime().hasTenantIdorRules) {
        const { params, namedParams } = normalizeSqlParams(execArgs);
        checkTenantIdor({
          sql,
          dialect: "sqlite",
          sinkPackage: "better-sqlite3",
          sinkOperation: op,
          params,
          namedParams,
        });
      }
      return origFn.apply(this, execArgs);
    };
  }
  s[STMT_HOOKED_KEY] = true;
  return stmt;
}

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
        if (method === "exec" && getRuntime().hasTenantIdorRules) {
          checkTenantIdor({
            sql,
            dialect: "sqlite",
            sinkPackage: "better-sqlite3",
            sinkOperation: op,
          });
        }
      }
      const result = orig.call(this, sql, ...rest);
      if (
        method === "prepare" &&
        !isInPrismaRawQuery() &&
        typeof sql === "string" &&
        sql.length > 0 &&
        getRuntime().hasTenantIdorRules
      ) {
        return wrapStatementForTenantIdor(result, sql);
      }
      return result;
    };
    patched = true;
  }

  proto[HOOKED_KEY] = true;
  if (patched) {
    getRuntime().registerHook("better-sqlite3", compat.version);
  }
}
