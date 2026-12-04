import { AsyncLocalStorage } from "node:async_hooks";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import { checkTenantIdor, normalizeSqlParams } from "../tenant-idor.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const PRISMA_CLIENT_HOOKED = Symbol.for("zasp.firewall.prismaClient.hooked.v1");
const PRISMA_RUNTIME_HOOKED = Symbol.for("zasp.firewall.prismaRuntime.hooked.v1");
const PRISMA_EXTENDED_HOOKED = Symbol.for("zasp.firewall.prismaExtended.hooked.v1");
const IN_PRISMA_RAW_ALS = Symbol.for("zasp.firewall.inPrismaRawQuery.v1");

const RAW_METHODS = [
  "$queryRawUnsafe",
  "$executeRawUnsafe",
  "$queryRaw",
  "$executeRaw",
] as const;

type PrismaRawMethod = (typeof RAW_METHODS)[number];

interface PrismaSqlLike {
  sql?: unknown;
  text?: unknown;
  strings?: unknown;
  values?: unknown;
}

interface PrismaEngineConfigLike {
  activeProvider?: unknown;
  datasourceOverrides?: unknown;
}

interface PrismaClientInstanceLike {
  _engineConfig?: PrismaEngineConfigLike;
  _activeProvider?: unknown;
  $queryRawUnsafe?: (...args: unknown[]) => unknown;
  $executeRawUnsafe?: (...args: unknown[]) => unknown;
  $queryRaw?: (...args: unknown[]) => unknown;
  $executeRaw?: (...args: unknown[]) => unknown;
  $extends?: (...args: unknown[]) => unknown;
  [PRISMA_CLIENT_HOOKED]?: boolean;
  [PRISMA_EXTENDED_HOOKED]?: boolean;
}

interface PrismaModuleLike {
  PrismaClient?: { prototype?: PrismaClientInstanceLike };
  default?: { PrismaClient?: { prototype?: PrismaClientInstanceLike } };
  getPrismaClient?: (...args: unknown[]) => unknown;
  [PRISMA_RUNTIME_HOOKED]?: boolean;
}

function getInPrismaRawStorage(): AsyncLocalStorage<boolean> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[IN_PRISMA_RAW_ALS] as AsyncLocalStorage<boolean> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<boolean>();
    g[IN_PRISMA_RAW_ALS] = als;
  }
  return als;
}

export function isInPrismaRawQuery(): boolean {
  const g = globalThis as Record<symbol, unknown>;
  const als = g[IN_PRISMA_RAW_ALS] as AsyncLocalStorage<boolean> | undefined;
  return als !== undefined && als.getStore() === true;
}

function inferDialect(client: unknown): "postgres" | "mysql" | "sqlite" | "generic" {
  if (!client || typeof client !== "object") {
    return "generic";
  }
  const inst = client as PrismaClientInstanceLike;
  const rawProvider = String(
    inst._engineConfig?.activeProvider ?? inst._activeProvider ?? "",
  ).toLowerCase();
  if (
    rawProvider === "postgresql" ||
    rawProvider === "postgres" ||
    rawProvider === "cockroachdb"
  ) {
    return "postgres";
  }
  if (rawProvider === "mysql" || rawProvider === "mariadb") {
    return "mysql";
  }
  if (rawProvider === "sqlite") {
    return "sqlite";
  }
  return "generic";
}

function isSqlObject(val: unknown): val is PrismaSqlLike {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    return false;
  }
  const obj = val as PrismaSqlLike;
  return (
    Array.isArray(obj.strings) &&
    Array.isArray(obj.values) &&
    obj.strings.every((s) => typeof s === "string")
  );
}

function reconstructTaggedSql(
  strings: readonly string[],
  values: readonly unknown[],
  dialect: "postgres" | "mysql" | "sqlite" | "generic",
  paramCounter: { count: number },
  depth = 0,
): string {
  if (depth > 8) {
    return strings.join(dialect === "postgres" ? "$1" : "?");
  }
  let out = "";
  for (let i = 0; i < strings.length; i += 1) {
    out += strings[i] ?? "";
    if (i < values.length) {
      const val = values[i];
      if (isSqlObject(val)) {
        out += reconstructTaggedSql(
          val.strings as string[],
          val.values as unknown[],
          dialect,
          paramCounter,
          depth + 1,
        );
      } else {
        paramCounter.count += 1;
        out += dialect === "postgres" ? `$${paramCounter.count}` : "?";
      }
    }
  }
  return out;
}

function extractRawQuerySql(
  method: PrismaRawMethod,
  args: unknown[],
  dialect: "postgres" | "mysql" | "sqlite" | "generic",
): string | undefined {
  const first = args[0];
  if (method === "$queryRawUnsafe" || method === "$executeRawUnsafe") {
    return typeof first === "string" ? first : undefined;
  }

  // $queryRaw / $executeRaw accept either a Prisma.Sql object or a tagged template (strings, ...values)
  if (isSqlObject(first)) {
    return reconstructTaggedSql(
      first.strings as string[],
      first.values as unknown[],
      dialect,
      { count: 0 },
    );
  }
  if (Array.isArray(first) && first.every((s) => typeof s === "string")) {
    return reconstructTaggedSql(first, args.slice(1), dialect, { count: 0 });
  }
  if (first && typeof first === "object") {
    const sqlText = (first as PrismaSqlLike).sql;
    if (typeof sqlText === "string") {
      return sqlText;
    }
  }
  return undefined;
}

function extractRawQueryParams(method: PrismaRawMethod, args: unknown[]): unknown[] {
  const first = args[0];
  if (method === "$queryRawUnsafe" || method === "$executeRawUnsafe") {
    return args.slice(1);
  }
  const collected: unknown[] = [];
  const collectSql = (vals: readonly unknown[], depth = 0): void => {
    if (depth > 8) {
      return;
    }
    for (const v of vals) {
      if (isSqlObject(v)) {
        collectSql(v.values as unknown[], depth + 1);
      } else {
        collected.push(v);
      }
    }
  };
  if (isSqlObject(first)) {
    collectSql(first.values as unknown[]);
  } else if (Array.isArray(first) && first.every((s) => typeof s === "string")) {
    collectSql(args.slice(1));
  }
  return collected;
}

function wrapRawMethod(
  orig: (...args: unknown[]) => unknown,
  method: PrismaRawMethod,
): (...args: unknown[]) => unknown {
  return function zaspWrappedPrismaRaw(this: unknown, ...args: unknown[]): unknown {
    const als = getInPrismaRawStorage();
    if (als.getStore() === true) {
      return orig.apply(this, args);
    }

    const dialect = inferDialect(this);
    const sql = extractRawQuerySql(method, args, dialect);
    if (typeof sql === "string" && sql.length > 0) {
      try {
        checkSink({
          sinkKind: "sql",
          sinkPackage: "@prisma/client",
          sinkOperation: method,
          payload: sql,
          dialect,
        });
        if (getRuntime().hasTenantIdorRules) {
          const { params, namedParams } = normalizeSqlParams(extractRawQueryParams(method, args));
          checkTenantIdor({
            sql,
            dialect,
            sinkPackage: "@prisma/client",
            sinkOperation: method,
            params,
            namedParams,
          });
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          return Promise.reject(err);
        }
        // Fail open: non-FirewallBlockedError never prevents Prisma from running.
      }
    }

    return als.run(true, () => orig.apply(this, args));
  };
}

function wrapExtendedClientProxy(extended: unknown): unknown {
  if (!extended || typeof extended !== "object") {
    return extended;
  }
  const obj = extended as PrismaClientInstanceLike;
  if (obj[PRISMA_EXTENDED_HOOKED]) {
    return extended;
  }

  return new Proxy(obj, {
    get(target, prop, receiver) {
      if (prop === PRISMA_EXTENDED_HOOKED) {
        return true;
      }
      const value = Reflect.get(target, prop, receiver);
      if (
        typeof prop === "string" &&
        (RAW_METHODS as readonly string[]).includes(prop) &&
        typeof value === "function"
      ) {
        return wrapRawMethod(
          value.bind(target) as (...args: unknown[]) => unknown,
          prop as PrismaRawMethod,
        );
      }
      if (prop === "$extends" && typeof value === "function") {
        return function zaspWrappedNestedExtends(...args: unknown[]): unknown {
          const nextClient = (value as (...a: unknown[]) => unknown).apply(target, args);
          return wrapExtendedClientProxy(nextClient);
        };
      }
      return value;
    },
  });
}

function patchPrismaClientProto(proto: PrismaClientInstanceLike): boolean {
  if (proto[PRISMA_CLIENT_HOOKED]) {
    return false;
  }

  let patched = false;
  for (const method of RAW_METHODS) {
    const orig = proto[method];
    if (typeof orig === "function") {
      proto[method] = wrapRawMethod(orig, method);
      patched = true;
    }
  }

  const origExtends = proto.$extends;
  if (typeof origExtends === "function") {
    proto.$extends = function zaspWrappedPrismaExtends(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      const extended = origExtends.apply(this, args);
      return wrapExtendedClientProxy(extended);
    };
  }

  proto[PRISMA_CLIENT_HOOKED] = true;
  return patched;
}

/**
 * Hook either a generated `@prisma/client` module (`{ PrismaClient }`) OR the
 * `@prisma/client/runtime/{library,client,binary}.js` factory (`{ getPrismaClient }`).
 */
export function hookPrismaModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): unknown {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return mod;
  }
  const prismaMod = mod as PrismaModuleLike;
  if (prismaMod[PRISMA_RUNTIME_HOOKED]) {
    return mod;
  }

  const clientProto =
    prismaMod.PrismaClient?.prototype ?? prismaMod.default?.PrismaClient?.prototype;
  const hasRuntimeFactory = typeof prismaMod.getPrismaClient === "function";
  if (!clientProto && !hasRuntimeFactory) {
    return mod;
  }

  const compat = checkHookCompatibility("@prisma/client", { ...compatOpts, mod });
  if (!compat.supported) {
    return mod;
  }

  let patched = false;
  let resultMod: unknown = mod;

  if (clientProto && patchPrismaClientProto(clientProto)) {
    patched = true;
  }

  if (hasRuntimeFactory) {
    const origGetPrismaClient = prismaMod.getPrismaClient!;
    const wrappedGetPrismaClient = function zaspWrappedGetPrismaClient(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      const ctor = origGetPrismaClient.apply(this, args) as {
        prototype?: PrismaClientInstanceLike;
      };
      if (ctor?.prototype) {
        patchPrismaClientProto(ctor.prototype);
      }
      return ctor;
    };

    const desc = Object.getOwnPropertyDescriptor(prismaMod, "getPrismaClient");
    if (!desc || desc.writable || desc.configurable) {
      try {
        Object.defineProperty(prismaMod, "getPrismaClient", {
          value: wrappedGetPrismaClient,
          enumerable: true,
          configurable: true,
          writable: true,
        });
        prismaMod[PRISMA_RUNTIME_HOOKED] = true;
        patched = true;
      } catch {
        // Fall through to Proxy wrapper below.
      }
    }

    if (!patched) {
      resultMod = new Proxy(prismaMod, {
        get(target, prop, receiver) {
          if (prop === PRISMA_RUNTIME_HOOKED) {
            return true;
          }
          if (prop === "getPrismaClient") {
            return wrappedGetPrismaClient;
          }
          return Reflect.get(target, prop, receiver);
        },
      });
      patched = true;
    }
  }

  if (patched) {
    getRuntime().registerHook("@prisma/client", compat.version);
  }
  return resultMod;
}
