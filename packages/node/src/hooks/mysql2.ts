import { AsyncLocalStorage } from "node:async_hooks";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import { checkTenantIdor, normalizeSqlParams } from "../tenant-idor.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import { isInPrismaRawQuery } from "./prisma.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.mysql2.hooked.v1");
const IN_CHECK_ALS_KEY = Symbol.for("zasp.firewall.mysql2.inCheckAls.v1");

function getInCheckStorage(): AsyncLocalStorage<boolean> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[IN_CHECK_ALS_KEY] as AsyncLocalStorage<boolean> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<boolean>();
    g[IN_CHECK_ALS_KEY] = als;
  }
  return als;
}

interface Mysql2ProtoLike {
  query?: (...args: unknown[]) => unknown;
  execute?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface Mysql2ModuleLike {
  Connection?: { prototype?: Mysql2ProtoLike };
  Pool?: { prototype?: Mysql2ProtoLike };
  PoolConnection?: { prototype?: Mysql2ProtoLike };
  PromiseConnection?: { prototype?: Mysql2ProtoLike };
  PromisePool?: { prototype?: Mysql2ProtoLike };
  PromisePoolConnection?: { prototype?: Mysql2ProtoLike };
}

function extractSql(firstArg: unknown): string {
  if (typeof firstArg === "string") {
    return firstArg;
  }
  if (firstArg && typeof firstArg === "object") {
    const sql = (firstArg as { sql?: unknown }).sql;
    if (typeof sql === "string") {
      return sql;
    }
  }
  return "";
}

function extractCallback(args: unknown[]): ((err: unknown) => void) | undefined {
  const last = args[args.length - 1];
  return typeof last === "function" ? (last as (err: unknown) => void) : undefined;
}

function extractMysqlValues(args: unknown[]): unknown {
  const first = args[0];
  if (first && typeof first === "object" && "values" in first) {
    return (first as { values?: unknown }).values;
  }
  if (args.length >= 2 && typeof args[1] !== "function") {
    return args[1];
  }
  return undefined;
}

function wrapProto(
  proto: Mysql2ProtoLike,
  prefix: string,
  isPromiseApi: boolean,
): boolean {
  if (proto[HOOKED_KEY]) {
    return false;
  }
  let wrappedAny = false;

  for (const method of ["query", "execute"] as const) {
    const orig = proto[method];
    if (typeof orig !== "function") {
      continue;
    }
    const op = `${prefix}.${method}`;
    proto[method] = function zaspWrappedMysql2(this: unknown, ...args: unknown[]): unknown {
      const als = getInCheckStorage();
      if (als.getStore() !== true && !isInPrismaRawQuery()) {
        const sql = extractSql(args[0]);
        try {
          checkSink({
            sinkKind: "sql",
            sinkPackage: "mysql2",
            sinkOperation: op,
            payload: sql,
            dialect: "mysql",
          });
          if (sql.length > 0 && getRuntime().hasTenantIdorRules) {
            const { params, namedParams } = normalizeSqlParams(extractMysqlValues(args));
            checkTenantIdor({
              sql,
              dialect: "mysql",
              sinkPackage: "mysql2",
              sinkOperation: op,
              params,
              namedParams,
            });
          }
        } catch (err) {
          if (isFirewallBlockedError(err)) {
            if (isPromiseApi) {
              return Promise.reject(err);
            }
            const cb = extractCallback(args);
            if (cb) {
              cb(err);
              return undefined;
            }
            throw err;
          }
        }
      }
      return als.run(true, () => orig.apply(this, args));
    };
    wrappedAny = true;
  }

  proto[HOOKED_KEY] = true;
  return wrappedAny;
}

export function hookMysql2Module(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): void {
  if (!mod || typeof mod !== "object") {
    return;
  }
  const compat = checkHookCompatibility("mysql2", { ...compatOpts, mod });
  if (!compat.supported) {
    return;
  }
  const m = mod as Mysql2ModuleLike;
  let patched = false;

  const callbackTargets: Array<[Mysql2ProtoLike | undefined, string]> = [
    [m.Connection?.prototype, "connection"],
    [m.Pool?.prototype, "pool"],
    [m.PoolConnection?.prototype, "pool_connection"],
  ];
  for (const [proto, prefix] of callbackTargets) {
    if (proto && wrapProto(proto, prefix, false)) {
      patched = true;
    }
  }

  const promiseTargets: Array<[Mysql2ProtoLike | undefined, string]> = [
    [m.PromiseConnection?.prototype, "promise_connection"],
    [m.PromisePool?.prototype, "promise_pool"],
    [m.PromisePoolConnection?.prototype, "promise_pool_connection"],
  ];
  for (const [proto, prefix] of promiseTargets) {
    if (proto && wrapProto(proto, prefix, true)) {
      patched = true;
    }
  }

  if (patched) {
    getRuntime().registerHook("mysql2", compat.version);
  }
}
