import moduleApi, { createRequire } from "node:module";
import {
  type RequestContext,
  getRequestContext,
  isBypassingHooks,
} from "../context.js";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.dns.hooked.v1");

function formatDnsTarget(hostname: string): string {
  const bracketed =
    hostname.includes(":") && !hostname.startsWith("[")
      ? `[${hostname}]`
      : hostname;
  return `tcp://${bracketed}`;
}

function recordAndCheckResolved(
  ctx: RequestContext,
  op: string,
  hostname: string,
  ips: string[],
): void {
  if (ips.length === 0) {
    return;
  }
  for (const ip of ips) {
    ctx.resolvedHosts.set(ip, hostname);
  }
  checkSink({
    sinkKind: "ssrf",
    sinkPackage: "dns",
    sinkOperation: op,
    payload: formatDnsTarget(hostname),
    dialect: "dns",
    resolvedIps: ips,
  });
}

function extractIpsFromLookupResult(result: unknown): string[] {
  if (typeof result === "string" && result.length > 0) {
    return [result];
  }
  if (Array.isArray(result)) {
    const out: string[] = [];
    for (const item of result) {
      if (typeof item === "string") {
        out.push(item);
      } else if (
        item &&
        typeof item === "object" &&
        typeof (item as { address?: unknown }).address === "string"
      ) {
        out.push((item as { address: string }).address);
      }
    }
    return out;
  }
  if (
    result &&
    typeof result === "object" &&
    typeof (result as { address?: unknown }).address === "string"
  ) {
    return [(result as { address: string }).address];
  }
  return [];
}

function wrapCallbackDnsMethod(
  dnsMod: Record<string | symbol, unknown>,
  method: "lookup" | "resolve" | "resolve4" | "resolve6",
): void {
  const orig = dnsMod[method];
  if (typeof orig !== "function") {
    return;
  }
  const origFn = orig as (...args: unknown[]) => unknown;

  dnsMod[method] = function zaspDnsCallback(this: unknown, ...args: unknown[]): unknown {
    const ctx = !isBypassingHooks() ? getRequestContext() : undefined;
    const hostname = typeof args[0] === "string" ? args[0] : "";
    if (!ctx || !hostname) {
      return origFn.apply(this, args);
    }

    const cbIdx = args.length - 1;
    const origCb =
      cbIdx >= 1 && typeof args[cbIdx] === "function"
        ? (args[cbIdx] as (...cbArgs: unknown[]) => void)
        : undefined;

    try {
      checkSink({
        sinkKind: "ssrf",
        sinkPackage: "dns",
        sinkOperation: method,
        payload: formatDnsTarget(hostname),
        dialect: "dns",
      });
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        if (origCb) {
          queueMicrotask(() => origCb(err));
          return undefined;
        }
        throw err;
      }
    }

    if (!origCb) {
      return origFn.apply(this, args);
    }

    const nextArgs = [...args];
    nextArgs[cbIdx] = function zaspDnsResultCb(
      err: unknown,
      addressOrRecords: unknown,
      ...restCb: unknown[]
    ): void {
      if (err) {
        origCb(err, addressOrRecords, ...restCb);
        return;
      }
      const ips = extractIpsFromLookupResult(addressOrRecords);
      try {
        recordAndCheckResolved(ctx, method, hostname, ips);
      } catch (checkErr) {
        if (isFirewallBlockedError(checkErr)) {
          origCb(checkErr);
          return;
        }
      }
      origCb(null, addressOrRecords, ...restCb);
    };

    return origFn.apply(this, nextArgs);
  };
}

function wrapPromiseDnsMethod(
  promisesObj: Record<string, unknown>,
  method: "lookup" | "resolve" | "resolve4" | "resolve6",
): void {
  const orig = promisesObj[method];
  if (typeof orig !== "function") {
    return;
  }
  const origFn = orig as (...args: unknown[]) => Promise<unknown>;
  const op = `promises.${method}`;

  promisesObj[method] = async function zaspDnsPromise(
    this: unknown,
    ...args: unknown[]
  ): Promise<unknown> {
    const ctx = !isBypassingHooks() ? getRequestContext() : undefined;
    const hostname = typeof args[0] === "string" ? args[0] : "";
    if (!ctx || !hostname) {
      return origFn.apply(this, args);
    }

    checkSink({
      sinkKind: "ssrf",
      sinkPackage: "dns",
      sinkOperation: op,
      payload: formatDnsTarget(hostname),
      dialect: "dns",
    });

    const res = await origFn.apply(this, args);
    const ips = extractIpsFromLookupResult(res);
    recordAndCheckResolved(ctx, op, hostname, ips);
    return res;
  };
}

export function installDnsHook(): void {
  const req = createRequire(import.meta.url);
  const dnsMod = req("node:dns") as Record<string | symbol, unknown>;
  if (dnsMod[HOOKED_KEY]) {
    return;
  }

  for (const method of ["lookup", "resolve", "resolve4", "resolve6"] as const) {
    wrapCallbackDnsMethod(dnsMod, method);
  }

  const promisesObj = dnsMod.promises as Record<string, unknown> | undefined;
  if (promisesObj && typeof promisesObj === "object") {
    for (const method of ["lookup", "resolve", "resolve4", "resolve6"] as const) {
      wrapPromiseDnsMethod(promisesObj, method);
    }
  }

  dnsMod[HOOKED_KEY] = true;
  if (typeof moduleApi.syncBuiltinESMExports === "function") {
    moduleApi.syncBuiltinESMExports();
  }
  getRuntime().registerHook("dns", process.versions.node);
}
