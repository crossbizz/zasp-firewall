import { AsyncLocalStorage } from "node:async_hooks";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import { checkTenantIdor, normalizeSqlParams } from "../tenant-idor.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";
import { isInPrismaRawQuery } from "./prisma.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.pg.hooked.v1");
const IN_POOL_ALS_KEY = Symbol.for("zasp.firewall.pg.inPoolAls.v1");

function getInPoolStorage(): AsyncLocalStorage<boolean> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[IN_POOL_ALS_KEY] as AsyncLocalStorage<boolean> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<boolean>();
    g[IN_POOL_ALS_KEY] = als;
  }
  return als;
}

interface PgQueryConfigLike {
  text?: unknown;
  values?: unknown[];
}

interface PgProtoLike {
  query?: (...args: unknown[]) => unknown;
  [HOOKED_KEY]?: boolean;
}

interface PgModuleLike {
  Client?: { prototype?: PgProtoLike };
  Pool?: { prototype?: PgProtoLike };
}

function extractSqlText(firstArg: unknown): string {
  if (typeof firstArg === "string") {
    return firstArg;
  }
  if (firstArg && typeof firstArg === "object") {
    const text = (firstArg as PgQueryConfigLike).text;
    if (typeof text === "string") {
      return text;
    }
  }
  return "";
}

function extractCallback(args: unknown[]): ((err: unknown, res?: unknown) => void) | undefined {
  const last = args[args.length - 1];
  return typeof last === "function"
    ? (last as (err: unknown, res?: unknown) => void)
    : undefined;
}

function extractPgValues(args: unknown[]): unknown {
  const first = args[0];
  if (first && typeof first === "object" && "values" in first) {
    return (first as PgQueryConfigLike).values;
  }
  if (Array.isArray(args[1])) {
    return args[1];
  }
  return undefined;
}

function wrapQueryPrototype(
  proto: PgProtoLike,
  operation: "client.query" | "pool.query",
): void {
  if (proto[HOOKED_KEY] || typeof proto.query !== "function") {
    return;
  }
  const origQuery = proto.query;

  proto.query = function zaspWrappedPgQuery(this: unknown, ...args: unknown[]): unknown {
    const inPoolAls = getInPoolStorage();
    const skipBecausePoolChecked =
      (operation === "client.query" && inPoolAls.getStore() === true) ||
      isInPrismaRawQuery();

    if (!skipBecausePoolChecked) {
      const sql = extractSqlText(args[0]);
      try {
        checkSink({
          sinkKind: "sql",
          sinkPackage: "pg",
          sinkOperation: operation,
          payload: sql,
          dialect: "postgres",
        });
        if (sql.length > 0 && getRuntime().hasTenantIdorRules) {
          const { params, namedParams } = normalizeSqlParams(extractPgValues(args));
          checkTenantIdor({
            sql,
            dialect: "postgres",
            sinkPackage: "pg",
            sinkOperation: operation,
            params,
            namedParams,
          });
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          const cb = extractCallback(args);
          if (cb) {
            cb(err);
            return undefined;
          }
          return Promise.reject(err);
        }
        // Fail open: non-FirewallBlockedError never blocks original query.
      }
    }

    if (operation === "pool.query") {
      return inPoolAls.run(true, () => origQuery.apply(this, args));
    }
    return origQuery.apply(this, args);
  };

  proto[HOOKED_KEY] = true;
}

export function hookPgModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): void {
  if (!mod || typeof mod !== "object") {
    return;
  }
  const compat = checkHookCompatibility("pg", { ...compatOpts, mod });
  if (!compat.supported) {
    return;
  }
  const pgMod = mod as PgModuleLike;
  let patched = false;
  if (pgMod.Client?.prototype) {
    wrapQueryPrototype(pgMod.Client.prototype, "client.query");
    patched = true;
  }
  if (pgMod.Pool?.prototype) {
    wrapQueryPrototype(pgMod.Pool.prototype, "pool.query");
    patched = true;
  }
  if (patched) {
    getRuntime().registerHook("pg", compat.version);
  }
}
