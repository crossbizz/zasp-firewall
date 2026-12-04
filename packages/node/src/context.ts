import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import type { WireActorInfo, WireInput, WireRequestInfo } from "./wasm.js";

const MAX_INPUT_VALUES = 512;
const MAX_INPUT_BYTES = 64 * 1024;
const MAX_DEPTH = 8;
const PROC_REQ_PREFIX = crypto.randomBytes(3).toString("hex");
let reqCounter = 0;

function nextRequestId(): string {
  reqCounter = (reqCounter + 1) >>> 0;
  return `req_${PROC_REQ_PREFIX}${reqCounter.toString(16).padStart(6, "0")}`;
}

const SKIP_HEADERS = new Set<string>([
  "authorization",
  "content-length",
  "content-type",
  "host",
  "connection",
  "accept",
  "accept-encoding",
  "accept-language",
  "user-agent",
  "cookie",
  "x-zasp-agent-id",
]);

export interface IncomingRequestLike {
  method?: string;
  url?: string;
  baseUrl?: string;
  path?: string;
  originalUrl?: string;
  routerPath?: string;
  routeOptions?: { url?: string };
  ip?: string;
  socket?: { remoteAddress?: string };
  raw?: { socket?: { remoteAddress?: string } };
  headers?: Record<string, string | string[] | undefined>;
  query?: Record<string, unknown>;
  params?: Record<string, unknown>;
  body?: unknown;
  cookies?: Record<string, unknown>;
  route?: { path?: string };
}

export interface RequestContextInit {
  requestId?: string;
  method?: string;
  route?: string;
  clientIp?: string;
  forwardedFor?: string;
  userAgent?: string;
  inputs?: WireInput[];
  req?: IncomingRequestLike;
}

export class RequestContext {
  public readonly requestId: string;
  public method: string;
  private _route: string | undefined;
  private _clientIp: string | undefined;
  private _clientIpResolved: boolean;
  public forwardedFor: string | undefined;
  public userAgent: string | undefined;
  public userId: string | undefined;
  public userRole: string | undefined;
  public agentId: string | undefined;
  public tenantId: string | undefined;
  private _resolvedHosts: Map<string, string> | undefined;
  private readonly explicitInputs: WireInput[] | undefined;
  private readonly reqRef: IncomingRequestLike | undefined;

  constructor(init: RequestContextInit = {}) {
    this.requestId = init.requestId ?? nextRequestId();
    const rawMethod = init.method ?? init.req?.method ?? "GET";
    this.method =
      rawMethod === "GET" || rawMethod === "POST" || rawMethod === "PUT" || rawMethod === "DELETE"
        ? rawMethod
        : rawMethod.toUpperCase();
    this._route = init.route;
    if (init.clientIp !== undefined) {
      this._clientIp = init.clientIp;
      this._clientIpResolved = true;
    } else {
      this._clientIp = undefined;
      this._clientIpResolved = init.req === undefined;
    }
    const headers = init.req?.headers;
    const rawXff = init.forwardedFor ?? headers?.["x-forwarded-for"];
    this.forwardedFor = Array.isArray(rawXff) ? rawXff.join(", ") : rawXff;
    const ua = init.userAgent ?? headers?.["user-agent"];
    this.userAgent = Array.isArray(ua) ? ua[0] : ua;
    const rawAgent = headers?.["x-zasp-agent-id"];
    if (rawAgent !== undefined) {
      const agentStr = Array.isArray(rawAgent) ? rawAgent[0] : rawAgent;
      if (typeof agentStr === "string" && agentStr.trim().length > 0) {
        this.agentId = agentStr.trim();
      }
    }
    this.explicitInputs = init.inputs && init.inputs.length > 0 ? [...init.inputs] : undefined;
    this.reqRef = init.req;
  }

  public get route(): string {
    if (this._route === undefined) {
      this._route = extractRoute(this.reqRef) ?? "";
    }
    return this._route;
  }

  public set route(value: string) {
    this._route = value;
  }

  public get clientIp(): string | undefined {
    if (!this._clientIpResolved) {
      this._clientIpResolved = true;
      this._clientIp =
        this.reqRef?.socket?.remoteAddress ??
        this.reqRef?.raw?.socket?.remoteAddress ??
        this.reqRef?.ip;
    }
    return this._clientIp;
  }

  public set clientIp(value: string | undefined) {
    this._clientIp = value;
    this._clientIpResolved = true;
  }

  public get resolvedHosts(): Map<string, string> {
    if (!this._resolvedHosts) {
      this._resolvedHosts = new Map();
    }
    return this._resolvedHosts;
  }

  /** Lazily extract and flatten inputs from the live Express/HTTP request on sink call. */
  public collectInputs(): WireInput[] {
    const out: WireInput[] = [];
    const state = { totalBytes: 0 };

    if (this.explicitInputs) {
      for (let i = 0; i < this.explicitInputs.length; i += 1) {
        const item = this.explicitInputs[i]!;
        addInputValue(out, state, item.source, item.path, item.value);
      }
    }

    const req = this.reqRef;
    if (!req) {
      return out;
    }

    if (req.query) {
      flattenInputValue(out, state, "query", "", req.query, 0);
    } else if (req.url && req.url.includes("?")) {
      const idx = req.url.indexOf("?");
      const params = new URLSearchParams(req.url.slice(idx + 1));
      for (const [k, v] of params.entries()) {
        if (v) {
          addInputValue(out, state, "query", k, v);
        } else if (k.includes("$")) {
          addInputValue(out, state, "query", k, k);
        }
      }
    }

    if (req.params) {
      flattenInputValue(out, state, "path", "", req.params, 0);
    }
    if (req.body !== undefined) {
      flattenInputValue(out, state, "body", "", req.body, 0);
    }
    if (req.cookies) {
      flattenInputValue(out, state, "cookie", "", req.cookies, 0);
    }
    if (req.headers) {
      for (const rawKey in req.headers) {
        if (rawKey !== "cookie" && SKIP_HEADERS.has(rawKey)) {
          continue;
        }
        const rawVal = req.headers[rawKey];
        if (rawVal === undefined) {
          continue;
        }
        const key = rawKey.toLowerCase();
        if (key === "cookie" && typeof rawVal === "string") {
          for (const part of rawVal.split(";")) {
            const eq = part.indexOf("=");
            if (eq > 0) {
              addInputValue(
                out,
                state,
                "cookie",
                part.slice(0, eq).trim(),
                part.slice(eq + 1).trim(),
              );
            }
          }
          continue;
        }
        if (SKIP_HEADERS.has(key)) {
          continue;
        }
        if (Array.isArray(rawVal)) {
          for (let idx = 0; idx < rawVal.length; idx += 1) {
            addInputValue(out, state, "header", `${key}[${idx}]`, rawVal[idx]);
          }
        } else {
          addInputValue(out, state, "header", key, rawVal);
        }
      }
    }

    return out;
  }

  public resolvedRoute(): string {
    return extractRoute(this.reqRef) || this.route;
  }

  public toWireRequest(): WireRequestInfo {
    const info: WireRequestInfo = {
      id: this.requestId,
      method: this.method,
      route: this.resolvedRoute(),
    };
    if (this.clientIp) {
      info.client_ip = this.clientIp;
    }
    if (this.userAgent) {
      info.user_agent = this.userAgent;
    }
    return info;
  }

  public toWireActor(): WireActorInfo | undefined {
    if (!this.userId && !this.userRole && !this.tenantId && !this.agentId) {
      return undefined;
    }
    const actor: WireActorInfo = {};
    if (this.userId !== undefined) {
      actor.user_id = this.userId;
    }
    if (this.userRole !== undefined) {
      actor.role = this.userRole;
    }
    if (this.tenantId !== undefined) {
      actor.tenant_id = this.tenantId;
    }
    if (this.agentId !== undefined) {
      actor.agent_id = this.agentId;
    }
    return actor;
  }
}

function addInputValue(
  out: WireInput[],
  state: { totalBytes: number },
  source: string,
  fieldPath: string,
  value: unknown,
): void {
  if (value === null || value === undefined) {
    return;
  }
  const text = typeof value === "string" ? value : String(value);
  if (text.length === 0 || out.length >= MAX_INPUT_VALUES) {
    return;
  }
  const size =
    text.length * 3 <= MAX_INPUT_BYTES - state.totalBytes
      ? text.length
      : Buffer.byteLength(text, "utf8");
  if (state.totalBytes + size > MAX_INPUT_BYTES) {
    return;
  }
  state.totalBytes += size;
  out.push({ source, path: fieldPath || "root", value: text });
}

function flattenInputValue(
  out: WireInput[],
  state: { totalBytes: number },
  source: string,
  prefix: string,
  val: unknown,
  depth: number,
): void {
  if (depth > MAX_DEPTH || out.length >= MAX_INPUT_VALUES || val === null || val === undefined) {
    return;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i += 1) {
      flattenInputValue(out, state, source, prefix ? `${prefix}[${i}]` : `[${i}]`, val[i], depth + 1);
    }
    return;
  }
  if (typeof val === "object") {
    const rec = val as Record<string, unknown>;
    for (const k in rec) {
      if (Object.prototype.hasOwnProperty.call(rec, k)) {
        const nextPath = prefix ? `${prefix}.${k}` : k;
        if (k.startsWith("$")) {
          addInputValue(out, state, source, nextPath, k);
        }
        flattenInputValue(out, state, source, nextPath, rec[k], depth + 1);
      }
    }
    return;
  }
  if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    addInputValue(out, state, source, prefix || "root", val);
  }
}

function extractRoute(req?: IncomingRequestLike): string | undefined {
  if (!req) {
    return undefined;
  }
  if (req.routeOptions?.url) {
    return req.routeOptions.url;
  }
  if (req.routerPath) {
    return req.routerPath;
  }
  if (req.route?.path) {
    const base = typeof req.baseUrl === "string" ? req.baseUrl : "";
    const sub = typeof req.route.path === "string" ? req.route.path : "";
    if (base && sub) {
      return sub === "/" ? base : `${base}${sub.startsWith("/") ? sub : `/${sub}`}`;
    }
    return sub || base || undefined;
  }
  if (req.path) {
    return req.path;
  }
  const raw = req.originalUrl ?? req.url;
  if (!raw) {
    return undefined;
  }
  const q = raw.indexOf("?");
  return q >= 0 ? raw.slice(0, q) : raw;
}

const ALS_KEY = Symbol.for("zasp.firewall.als.v1");
const BYPASS_ALS_KEY = Symbol.for("zasp.firewall.bypassAls.v1");
const BYPASS_DEPTH_KEY = Symbol.for("zasp.firewall.bypassDepth.v1");

function getStorage(): AsyncLocalStorage<RequestContext> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[ALS_KEY] as AsyncLocalStorage<RequestContext> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<RequestContext>();
    g[ALS_KEY] = als;
  }
  return als;
}

function getBypassStorage(): AsyncLocalStorage<boolean> {
  const g = globalThis as Record<symbol, unknown>;
  let als = g[BYPASS_ALS_KEY] as AsyncLocalStorage<boolean> | undefined;
  if (!als) {
    als = new AsyncLocalStorage<boolean>();
    g[BYPASS_ALS_KEY] = als;
  }
  return als;
}

export function isBypassingHooks(): boolean {
  const g = globalThis as Record<symbol, unknown>;
  const depth = (g[BYPASS_DEPTH_KEY] as number | undefined) ?? 0;
  if (depth > 0) {
    return true;
  }
  const als = g[BYPASS_ALS_KEY] as AsyncLocalStorage<boolean> | undefined;
  return als !== undefined && als.getStore() === true;
}

export function runBypassingHooks<T>(fn: () => T): T {
  const g = globalThis as Record<symbol, unknown>;
  const prev = (g[BYPASS_DEPTH_KEY] as number | undefined) ?? 0;
  g[BYPASS_DEPTH_KEY] = prev + 1;
  try {
    return getBypassStorage().run(true, fn);
  } finally {
    g[BYPASS_DEPTH_KEY] = prev;
  }
}

export function enterSyncBypass(): number {
  const g = globalThis as Record<symbol, unknown>;
  const prev = (g[BYPASS_DEPTH_KEY] as number | undefined) ?? 0;
  g[BYPASS_DEPTH_KEY] = prev + 1;
  return prev;
}

export function exitSyncBypass(prev: number): void {
  (globalThis as Record<symbol, unknown>)[BYPASS_DEPTH_KEY] = prev;
}

export function runSyncBypassingHooks<T>(fn: () => T): T {
  const prev = enterSyncBypass();
  try {
    return fn();
  } finally {
    exitSyncBypass(prev);
  }
}

export function getRequestContext(): RequestContext | undefined {
  return getStorage().getStore();
}

export function runWithContext<T>(
  ctxOrInit: RequestContext | RequestContextInit,
  fn: () => T,
): T {
  const ctx =
    ctxOrInit instanceof RequestContext ? ctxOrInit : new RequestContext(ctxOrInit);
  return getStorage().run(ctx, fn);
}
