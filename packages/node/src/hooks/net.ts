import moduleApi, { createRequire } from "node:module";
import { getRequestContext, isBypassingHooks } from "../context.js";
import { checkSink, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.net.hooked.v1");

interface NetConnectOptionsLike {
  host?: string;
  port?: number | string;
  path?: string;
  lookup?: (...args: unknown[]) => void;
}

interface NetSocketProtoLike {
  connect: (...args: unknown[]) => unknown;
  destroy?: (err?: unknown) => unknown;
  [HOOKED_KEY]?: boolean;
}

function formatTcpTarget(host: string, port?: number | string): string {
  const bracketed =
    host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  if (port === undefined || port === "") {
    return `tcp://${bracketed}`;
  }
  return `tcp://${bracketed}:${port}`;
}

function extractTcpTarget(args: unknown[]): {
  host: string;
  port: number | string | undefined;
  optionsRef: NetConnectOptionsLike | undefined;
} | undefined {
  let first = args[0];
  let second = args[1];

  // Handle normalized tuple from net._normalizeArgs: [[options, cb]]
  if (Array.isArray(first) && first.length > 0) {
    first = first[0];
  }

  if (first && typeof first === "object") {
    const opts = first as NetConnectOptionsLike;
    if (opts.path && opts.port === undefined) {
      // Unix domain socket / IPC pipe.
      return undefined;
    }
    const host = typeof opts.host === "string" && opts.host.length > 0 ? opts.host : "localhost";
    return { host, port: opts.port, optionsRef: opts };
  }

  if (typeof first === "number" || (typeof first === "string" && /^\d+$/.test(first))) {
    const host = typeof second === "string" && second.length > 0 ? second : "localhost";
    return { host, port: first, optionsRef: undefined };
  }

  return undefined;
}

function wrapCustomLookup(
  opts: NetConnectOptionsLike,
  port: number | string | undefined,
): void {
  if (typeof opts.lookup !== "function") {
    return;
  }
  const origLookup = opts.lookup;
  if ((origLookup as { _zaspWrapped?: boolean })._zaspWrapped) {
    return;
  }
  const wrapped = function zaspNetLookup(
    this: unknown,
    ...lookupArgs: unknown[]
  ): void {
    const hostname = String(lookupArgs[0] ?? "");
    const lookupOpts = lookupArgs[1];
    const cb = lookupArgs[2];
    const callback =
      typeof lookupOpts === "function"
        ? (lookupOpts as (err: unknown, address?: unknown, family?: unknown) => void)
        : (cb as ((err: unknown, address?: unknown, family?: unknown) => void) | undefined);

    if (!callback) {
      origLookup.apply(this, lookupArgs);
      return;
    }

    const wrappedCb = (err: unknown, address: unknown, family?: unknown): void => {
      if (err) {
        callback(err, address, family);
        return;
      }
      const ips: string[] = [];
      if (typeof address === "string") {
        ips.push(address);
      } else if (Array.isArray(address)) {
        for (const item of address) {
          if (item && typeof item === "object" && typeof (item as { address?: unknown }).address === "string") {
            ips.push((item as { address: string }).address);
          }
        }
      }
      if (ips.length > 0) {
        try {
          checkSink({
            sinkKind: "ssrf",
            sinkPackage: "net",
            sinkOperation: "socket.lookup",
            payload: formatTcpTarget(hostname, port),
            dialect: "tcp",
            resolvedIps: ips,
          });
        } catch (checkErr) {
          if (isFirewallBlockedError(checkErr)) {
            callback(checkErr);
            return;
          }
        }
      }
      callback(null, address, family);
    };

    if (typeof lookupOpts === "function") {
      origLookup.call(this, hostname, wrappedCb);
    } else {
      origLookup.call(this, hostname, lookupOpts, wrappedCb);
    }
  };
  (wrapped as { _zaspWrapped?: boolean })._zaspWrapped = true;
  opts.lookup = wrapped;
}

export function installNetHook(): void {
  const req = createRequire(import.meta.url);
  const netMod = req("node:net") as {
    Socket?: { prototype?: NetSocketProtoLike };
  };
  const proto = netMod.Socket?.prototype;
  if (!proto || proto[HOOKED_KEY] || typeof proto.connect !== "function") {
    return;
  }

  const origConnect = proto.connect;
  proto.connect = function zaspNetSocketConnect(
    this: NetSocketProtoLike,
    ...args: unknown[]
  ): unknown {
    if (!isBypassingHooks()) {
      const ctx = getRequestContext();
      if (ctx) {
        const target = extractTcpTarget(args);
        if (target) {
          const origHost = ctx.resolvedHosts.get(target.host) ?? target.host;
          checkSink({
            sinkKind: "ssrf",
            sinkPackage: "net",
            sinkOperation: "socket.connect",
            payload: formatTcpTarget(origHost, target.port),
            dialect: "tcp",
            resolvedIps: [target.host],
          });
          if (target.optionsRef) {
            wrapCustomLookup(target.optionsRef, target.port);
          }
        }
      }
    }
    return origConnect.apply(this, args);
  };

  proto[HOOKED_KEY] = true;
  if (typeof moduleApi.syncBuiltinESMExports === "function") {
    moduleApi.syncBuiltinESMExports();
  }
  getRuntime().registerHook("net", process.versions.node);
}
