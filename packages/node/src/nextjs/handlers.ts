import {
  type IncomingRequestLike,
  RequestContext,
  runWithContext,
} from "../context.js";
import { isFirewallBlockedError } from "../fail-open.js";
import { checkHookCompatibility } from "../hooks/compatibility.js";
import { protect } from "../index.js";
import { checkIngressAccess } from "../ingress/access.js";
import {
  checkParsedObjectPrototypePollution,
  checkRawBodyPrototypePollution,
  checkRequestQueryPrototypePollution,
} from "../ingress/prototype-pollution.js";
import { getRuntime } from "../runtime.js";
import { resolveBlockedResponse } from "../ux.js";
import type { WireInput } from "../wasm.js";
import {
  type DetectNextBypassOptions,
  type NextBypassReport,
  detectNextBundlerBypass,
} from "./bypass-detection.js";

const MAX_BODY_CAPTURE_BYTES = 64 * 1024;
const MAX_INPUT_VALUES = 512;
const MAX_DEPTH = 8;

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
]);

export interface NextRouteContext {
  params?: Promise<Record<string, unknown>> | Record<string, unknown>;
  [key: string]: unknown;
}

export type NextAppRouteHandler<
  TReq extends Request = Request,
  TCtx extends NextRouteContext = NextRouteContext,
> = (request: TReq, context?: TCtx) => Promise<Response> | Response;

export interface WithZaspRouteOptions {
  route?: string;
}

export interface NextApiResponseLike {
  headersSent?: boolean;
  statusCode?: number;
  setHeader?: (name: string, value: string) => unknown;
  status?: (code: number) => NextApiResponseLike;
  json?: (body: unknown) => unknown;
  end?: (body?: string) => unknown;
}

export type NextPagesApiHandler<
  TReq extends IncomingRequestLike = IncomingRequestLike,
  TRes extends NextApiResponseLike = NextApiResponseLike,
> = (req: TReq, res: TRes) => unknown | Promise<unknown>;

export interface WithZaspPagesApiOptions {
  route?: string;
}

interface BlockedResponsePayload {
  status: number;
  body: Record<string, unknown>;
  headers: Record<string, string>;
}

function buildBlockedPayload(
  requestId: string,
  route: string,
  method: string,
  statusCode = 403,
  retryAfter?: number,
): BlockedResponsePayload {
  return resolveBlockedResponse(
    requestId,
    route,
    method,
    getRuntime().blockHandler,
    statusCode,
    retryAfter,
  );
}

function createInputCollector(): {
  inputs: WireInput[];
  add: (source: string, fieldPath: string, value: unknown) => void;
  flatten: (source: string, prefix: string, value: unknown, depth?: number) => void;
} {
  const inputs: WireInput[] = [];
  let totalBytes = 0;

  const add = (source: string, fieldPath: string, value: unknown): void => {
    if (value === null || value === undefined || inputs.length >= MAX_INPUT_VALUES) {
      return;
    }
    const text = String(value);
    if (text.length === 0) {
      return;
    }
    const bytes = Buffer.byteLength(text, "utf8");
    if (totalBytes + bytes > MAX_BODY_CAPTURE_BYTES) {
      return;
    }
    totalBytes += bytes;
    inputs.push({ source, path: fieldPath || "root", value: text });
  };

  const flatten = (
    source: string,
    prefix: string,
    value: unknown,
    depth = 0,
  ): void => {
    if (depth > MAX_DEPTH || value === null || value === undefined) {
      return;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        flatten(source, prefix ? `${prefix}[${i}]` : `[${i}]`, value[i], depth + 1);
      }
      return;
    }
    if (typeof value === "object") {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        flatten(source, prefix ? `${prefix}.${k}` : k, v, depth + 1);
      }
      return;
    }
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      add(source, prefix || "root", value);
    }
  };

  return { inputs, add, flatten };
}

interface ExtractedWebRequest {
  ctx: RequestContext;
  rawUrl: string;
  rawBody: string;
  contentType: string;
}

async function extractWebRequestContext(
  request: Request,
  context: NextRouteContext | undefined,
  options: WithZaspRouteOptions,
): Promise<ExtractedWebRequest> {
  const collector = createInputCollector();
  let pathname = options.route ?? "";
  try {
    const parsedUrl = new URL(request.url, "http://localhost");
    if (!pathname) {
      pathname = parsedUrl.pathname;
    }
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      collector.add("query", k, v);
    }
  } catch {
    // Fail open on malformed URL.
  }

  try {
    if (context?.params !== undefined) {
      const resolvedParams = await Promise.resolve(context.params);
      if (resolvedParams && typeof resolvedParams === "object") {
        collector.flatten("path", "", resolvedParams);
      }
    }
  } catch {
    // Fail open on params extraction error.
  }

  let clientIp: string | undefined;
  let forwardedFor: string | undefined;
  let userAgent: string | undefined;
  let agentId: string | undefined;
  let contentType = "";
  try {
    request.headers.forEach((rawVal, rawKey) => {
      const key = rawKey.toLowerCase();
      if (key === "content-type") {
        contentType = rawVal.toLowerCase();
      } else if (key === "user-agent") {
        userAgent = rawVal;
      } else if (key === "x-zasp-agent-id") {
        const cleaned = rawVal.trim();
        if (cleaned) {
          agentId = cleaned;
        }
        return;
      } else if (key === "x-forwarded-for") {
        forwardedFor = rawVal;
        if (!clientIp) {
          clientIp = rawVal.split(",")[0]?.trim();
        }
      } else if (key === "x-real-ip" && !clientIp) {
        clientIp = rawVal.trim();
      }
      if (key === "cookie") {
        for (const part of rawVal.split(";")) {
          const eq = part.indexOf("=");
          if (eq > 0) {
            collector.add(
              "cookie",
              part.slice(0, eq).trim(),
              part.slice(eq + 1).trim(),
            );
          }
        }
        return;
      }
      if (!SKIP_HEADERS.has(key)) {
        collector.add("header", key, rawVal);
      }
    });
  } catch {
    // Fail open.
  }

  const method = (request.method ?? "GET").toUpperCase();
  let rawBody = "";
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    try {
      const cloned = request.clone();
      const rawText = await cloned.text();
      if (
        rawText.length > 0 &&
        Buffer.byteLength(rawText, "utf8") <= MAX_BODY_CAPTURE_BYTES
      ) {
        rawBody = rawText;
        if (contentType.includes("application/json")) {
          collector.flatten("body", "", JSON.parse(rawText));
        } else if (contentType.includes("application/x-www-form-urlencoded")) {
          const form = new URLSearchParams(rawText);
          for (const [k, v] of form.entries()) {
            collector.add("body", k, v);
          }
        } else if (contentType.startsWith("text/")) {
          collector.add("body", "raw", rawText);
        }
      }
    } catch {
      // Fail open if request body cannot be cloned or parsed.
    }
  }

  const ctx = new RequestContext({
    method,
    route: pathname,
    clientIp,
    forwardedFor,
    userAgent,
    inputs: collector.inputs,
  });
  if (agentId) {
    ctx.agentId = agentId;
  }
  return {
    ctx,
    rawUrl: request.url ?? "",
    rawBody,
    contentType,
  };
}

/**
 * Wrap a Next.js App Router route handler (`GET`, `POST`, etc.) so request inputs
 * populate `AsyncLocalStorage` and blocked sinks return HTTP 403 without leaking `rule_id`.
 */
export function withZaspRoute<
  TReq extends Request = Request,
  TCtx extends NextRouteContext = NextRouteContext,
>(
  handler: NextAppRouteHandler<TReq, TCtx>,
  options: WithZaspRouteOptions = {},
): (request: TReq, context?: TCtx) => Promise<Response> {
  return async function zaspNextAppRoute(
    request: TReq,
    context?: TCtx,
  ): Promise<Response> {
    let extracted: ExtractedWebRequest;
    try {
      extracted = await extractWebRequestContext(request, context, options);
    } catch {
      extracted = {
        ctx: new RequestContext({
          method: request?.method ?? "GET",
          route: options.route ?? "",
        }),
        rawUrl: request?.url ?? "",
        rawBody: "",
        contentType: "",
      };
    }
    const { ctx, rawUrl, rawBody, contentType } = extracted;

    const runtime = getRuntime();
    runtime.stats.recordRequest();
    const observedPath = options.route || ctx.resolvedRoute();
    if (observedPath) {
      runtime.discovery.recordRoute(ctx.method, observedPath, Boolean(options.route));
    }
    try {
      return await runWithContext(ctx, () => {
        checkIngressAccess(ctx, "next");
        checkRequestQueryPrototypePollution(ctx, "next", rawUrl);
        if (rawBody) {
          checkRawBodyPrototypePollution(ctx, "next", contentType, rawBody);
        }
        return handler(request, context);
      });
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        const requestId = err.requestId ?? ctx.requestId;
        const { status, body, headers } = buildBlockedPayload(
          requestId,
          ctx.resolvedRoute(),
          ctx.method,
          err.statusCode ?? 403,
          err.retryAfter,
        );
        return new Response(JSON.stringify(body), {
          status,
          headers: {
            ...headers,
            "content-type": "application/json; charset=utf-8",
          },
        });
      }
      throw err;
    }
  };
}

function sendPagesBlockedResponse(
  res: NextApiResponseLike,
  requestId: string,
  ctx: RequestContext,
  statusCode = 403,
  retryAfter?: number,
): void {
  if (res.headersSent) {
    return;
  }
  const { status, body, headers } = buildBlockedPayload(
    requestId,
    ctx.resolvedRoute(),
    ctx.method,
    statusCode,
    retryAfter,
  );
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== "content-type") {
      res.setHeader?.(k, v);
    }
  }
  if (typeof res.status === "function" && typeof res.json === "function") {
    const nextRes = res.status(status);
    if (typeof nextRes.json === "function") {
      nextRes.json(body);
      return;
    }
  }
  res.statusCode = status;
  res.setHeader?.("content-type", "application/json; charset=utf-8");
  res.end?.(JSON.stringify(body));
}

/**
 * Wrap a Next.js Pages Router API handler (`pages/api/*.ts`) with Zasp request
 * context tracking and HTTP 403 block response handling.
 */
export function withZaspPagesApi<
  TReq extends IncomingRequestLike = IncomingRequestLike,
  TRes extends NextApiResponseLike = NextApiResponseLike,
>(
  handler: NextPagesApiHandler<TReq, TRes>,
  options: WithZaspPagesApiOptions = {},
): (req: TReq, res: TRes) => Promise<unknown> {
  return async function zaspNextPagesApi(req: TReq, res: TRes): Promise<unknown> {
    let ctx: RequestContext;
    try {
      ctx = new RequestContext({ req, route: options.route });
    } catch {
      ctx = new RequestContext({ route: options.route ?? "" });
    }

    const runtime = getRuntime();
    runtime.stats.recordRequest();
    const observedPath = options.route || ctx.resolvedRoute();
    if (observedPath) {
      runtime.discovery.recordRoute(ctx.method, observedPath, Boolean(options.route));
    }
    try {
      return await runWithContext(ctx, () => {
        checkIngressAccess(ctx, "next");
        checkRequestQueryPrototypePollution(ctx, "next", req.url);
        if (req.body !== undefined) {
          checkParsedObjectPrototypePollution(ctx, "next", req.body, "body");
        }
        return handler(req, res);
      });
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        sendPagesBlockedResponse(
          res,
          err.requestId ?? ctx.requestId,
          ctx,
          err.statusCode ?? 403,
          err.retryAfter,
        );
        return undefined;
      }
      throw err;
    }
  };
}

/**
 * Initialize `@zasp/firewall` inside Next.js `instrumentation.ts` (`export function register()`),
 * register Next.js hook status, and check for unexternalized bundler bypasses at startup.
 */
export function registerZaspNext(
  options: DetectNextBypassOptions = {},
): NextBypassReport {
  if (process.env.NEXT_RUNTIME === "edge") {
    return {
      detected: false,
      nextBuildDetected: false,
      nextBuildDir: options.distDir ?? ".next",
      manifestFound: false,
      externalizedPackages: [],
      bypassedPackages: [],
      warnings: [],
    };
  }

  protect();
  const compat = checkHookCompatibility("next");
  if (compat.supported) {
    getRuntime().registerHook("next", compat.version);
  }
  return detectNextBundlerBypass(options);
}
