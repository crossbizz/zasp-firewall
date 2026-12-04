import { AsyncLocalStorage } from "node:async_hooks";
import { getRequestContext } from "../context.js";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "./compatibility.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.mongodb.hooked.v1");
const IN_MONGO_ALS_KEY = Symbol.for("zasp.firewall.mongodb.inOpAls.v1");

function getInMongoStorage(): AsyncLocalStorage<boolean> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[IN_MONGO_ALS_KEY] as AsyncLocalStorage<boolean> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<boolean>();
    g[IN_MONGO_ALS_KEY] = als;
  }
  return als;
}

interface MongoCollectionProto {
  [key: string]: unknown;
  [HOOKED_KEY]?: boolean;
}

interface MongoModuleLike {
  Collection?: { prototype?: MongoCollectionProto };
}

interface MethodSpec {
  name: string;
  docIndices: readonly number[];
  syncCursor: boolean;
}

const MONGODB_METHODS: readonly MethodSpec[] = [
  { name: "find", docIndices: [0], syncCursor: true },
  { name: "findOne", docIndices: [0], syncCursor: false },
  { name: "findOneAndUpdate", docIndices: [0, 1], syncCursor: false },
  { name: "findOneAndDelete", docIndices: [0], syncCursor: false },
  { name: "findOneAndReplace", docIndices: [0, 1], syncCursor: false },
  { name: "updateOne", docIndices: [0, 1], syncCursor: false },
  { name: "updateMany", docIndices: [0, 1], syncCursor: false },
  { name: "deleteOne", docIndices: [0], syncCursor: false },
  { name: "deleteMany", docIndices: [0], syncCursor: false },
  { name: "countDocuments", docIndices: [0], syncCursor: false },
  { name: "aggregate", docIndices: [0], syncCursor: true },
];

export function serializeMongoDocument(doc: unknown): string {
  if (doc === null || doc === undefined) {
    return "";
  }
  if (typeof doc === "string") {
    return doc;
  }
  const seen = new WeakSet<object>();
  try {
    const serialized = JSON.stringify(doc, (_key, value: unknown) => {
      if (typeof value === "bigint") {
        return value.toString();
      }
      if (value instanceof RegExp) {
        return value.source;
      }
      if (value instanceof Date) {
        return value.toISOString();
      }
      if (value && typeof value === "object") {
        const obj = value as Record<string, unknown>;
        if (obj._bsontype === "Code" && typeof obj.code === "string") {
          return obj.code;
        }
        if (typeof obj.toHexString === "function") {
          try {
            return String((obj.toHexString as () => unknown)());
          } catch {
            // Fall through to normal serialization.
          }
        }
        if (seen.has(obj)) {
          return "[Circular]";
        }
        seen.add(obj);
      }
      return value;
    });
    return serialized ?? "";
  } catch {
    return String(doc);
  }
}

function checkMongoDocuments(method: MethodSpec, args: unknown[]): void {
  const ctx = getRequestContext();
  if (!ctx) {
    return;
  }
  for (const idx of method.docIndices) {
    const doc = args[idx];
    if (doc === null || doc === undefined) {
      continue;
    }
    const payload = serializeMongoDocument(doc);
    if (!payload) {
      continue;
    }
    checkSink({
      sinkKind: "nosql",
      sinkPackage: "mongodb",
      sinkOperation: `collection.${method.name}`,
      payload,
      dialect: "mongodb",
    });
  }
}

function wrapMethod(proto: MongoCollectionProto, spec: MethodSpec): void {
  const orig = proto[spec.name];
  if (typeof orig !== "function") {
    return;
  }
  const origFn = orig as (this: unknown, ...args: unknown[]) => unknown;
  proto[spec.name] = function zaspWrappedMongoMethod(
    this: unknown,
    ...args: unknown[]
  ): unknown {
    const inMongoAls = getInMongoStorage();
    if (inMongoAls.getStore() === true) {
      return origFn.apply(this, args);
    }
    try {
      checkMongoDocuments(spec, args);
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        if (spec.syncCursor) {
          throw err;
        }
        return Promise.reject(err);
      }
      // Fail open on any non-FirewallBlockedError.
    }
    return inMongoAls.run(true, () => origFn.apply(this, args));
  };
}

export function hookMongodbModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): void {
  if (!mod || typeof mod !== "object") {
    return;
  }
  const mongoMod = mod as MongoModuleLike;
  const proto = mongoMod.Collection?.prototype;
  if (!proto || proto[HOOKED_KEY]) {
    return;
  }
  const compat = checkHookCompatibility("mongodb", { ...compatOpts, mod });
  if (!compat.supported) {
    return;
  }

  for (const spec of MONGODB_METHODS) {
    wrapMethod(proto, spec);
  }
  proto[HOOKED_KEY] = true;
  getRuntime().registerHook("mongodb", compat.version);
}
