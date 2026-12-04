import {
  type IncomingRequestLike,
  RequestContext,
  getRequestContext,
  runWithContext,
} from "../context.js";
import { isFirewallBlockedError } from "../fail-open.js";
import {
  type HookCompatCheckOptions,
  checkHookCompatibility,
} from "../hooks/compatibility.js";
import { checkIngressAccess } from "../ingress/access.js";
import {
  ZASP_BODY_PP_CHECKED,
  checkParsedObjectPrototypePollution,
  checkRawBodyBufferPrototypePollution,
  checkRequestQueryPrototypePollution,
} from "../ingress/prototype-pollution.js";
import { getRuntime } from "../runtime.js";
import { resolveBlockedResponse } from "../ux.js";

const EXPRESS_HOOKED = Symbol.for("zasp.firewall.express.hooked.v1");
const EXPRESS_PARSER_HOOKED = Symbol.for("zasp.firewall.express.parserHooked.v1");
const ERROR_MW_ATTACHED = Symbol.for("zasp.firewall.express.errorMw.v1");

interface ExpressResponseLike {
  headersSent?: boolean;
  statusCode?: number;
  setHeader?: (name: string, value: string) => unknown;
  status?: (code: number) => ExpressResponseLike;
  json?: (body: unknown) => unknown;
  end?: (body?: string) => unknown;
  once?: (event: string, listener: () => void) => unknown;
}

type NextFn = (err?: unknown) => void;

interface ExpressLayerLike {
  handle?: unknown;
}

interface ExpressRouterLike {
  stack?: ExpressLayerLike[];
}

interface ExpressAppLike {
  handle?: (req: IncomingRequestLike, res: ExpressResponseLike, out?: NextFn) => unknown;
  use?: (...handlers: unknown[]) => unknown;
  router?: ExpressRouterLike;
  _router?: ExpressRouterLike;
  [ERROR_MW_ATTACHED]?: boolean;
  [EXPRESS_HOOKED]?: boolean;
}

interface ExpressBodyParserOptions {
  verify?: (
    req: IncomingRequestLike,
    res: ExpressResponseLike,
    buf: Buffer,
    encoding: string,
  ) => void;
  [key: string]: unknown;
}

type ExpressBodyParserFactory = ((
  options?: ExpressBodyParserOptions,
) => unknown) & {
  [EXPRESS_PARSER_HOOKED]?: boolean;
};

interface ExpressModuleLike {
  application?: ExpressAppLike;
  json?: ExpressBodyParserFactory;
  urlencoded?: ExpressBodyParserFactory;
}

function sendBlockedResponse(
  res: ExpressResponseLike,
  err: { requestId?: string; statusCode?: number; retryAfter?: number },
  ctx: RequestContext | undefined,
): void {
  if (res.headersSent) {
    return;
  }
  const requestId = err.requestId ?? ctx?.requestId ?? "req_unknown";
  const resolved = resolveBlockedResponse(
    requestId,
    ctx?.resolvedRoute() ?? "",
    ctx?.method ?? "",
    getRuntime().blockHandler,
    err.statusCode ?? 403,
    err.retryAfter,
  );
  if (typeof res.setHeader === "function") {
    for (const [k, v] of Object.entries(resolved.headers)) {
      if (k.toLowerCase() !== "content-type") {
        res.setHeader(k, v);
      }
    }
  }
  if (typeof res.status === "function" && typeof res.json === "function") {
    const nextRes = res.status(resolved.status);
    if (typeof nextRes.json === "function") {
      nextRes.json(resolved.body);
      return;
    }
  }
  res.statusCode = resolved.status;
  res.setHeader?.("content-type", "application/json; charset=utf-8");
  res.end?.(JSON.stringify(resolved.body));
}

function observeExpressRoute(
  req: IncomingRequestLike,
  res: ExpressResponseLike,
  ctx: RequestContext,
): void {
  const discovery = getRuntime().discovery;
  const rawPath = ctx.route;
  if (discovery.hasSeenRawRoute(ctx.method, rawPath)) {
    return;
  }
  const record = (): void => {
    if (req.route?.path) {
      const base = typeof req.baseUrl === "string" ? req.baseUrl : "";
      const sub = typeof req.route.path === "string" ? req.route.path : "";
      const tmpl =
        base && sub
          ? sub === "/"
            ? base
            : `${base}${sub.startsWith("/") ? sub : `/${sub}`}`
          : sub || base;
      if (tmpl) {
        discovery.recordRoute(ctx.method, tmpl, true, rawPath);
        return;
      }
    }
    const status = typeof res.statusCode === "number" ? res.statusCode : 0;
    if (status >= 100 && status < 404 && rawPath) {
      discovery.recordRoute(ctx.method, rawPath, false);
    }
  };
  if (typeof res.once === "function") {
    res.once("finish", record);
  } else {
    record();
  }
}

export function zaspExpressMiddleware() {
  return function zaspMiddleware(
    req: IncomingRequestLike,
    res: ExpressResponseLike,
    next: NextFn,
  ): void {
    const existing = getRequestContext();
    if (existing) {
      try {
        if (
          req.body !== undefined &&
          !(req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED]
        ) {
          (req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
          checkParsedObjectPrototypePollution(existing, "express", req.body, "body");
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          sendBlockedResponse(res, err, existing);
          return;
        }
      }
      next();
      return;
    }
    const ctx = new RequestContext({ req });
    getRuntime().stats.recordRequest();
    observeExpressRoute(req, res, ctx);
    runWithContext(ctx, () => {
      try {
        checkIngressAccess(ctx, "express");
        checkRequestQueryPrototypePollution(ctx, "express", req.url);
        if (
          req.body !== undefined &&
          !(req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED]
        ) {
          (req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
          checkParsedObjectPrototypePollution(ctx, "express", req.body, "body");
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          sendBlockedResponse(res, err, ctx);
          return;
        }
      }
      next();
    });
  };
}

export function zaspExpressErrorMiddleware() {
  return function zaspErrorHandler(
    err: unknown,
    _req: IncomingRequestLike,
    res: ExpressResponseLike,
    next: NextFn,
  ): void {
    if (isFirewallBlockedError(err)) {
      sendBlockedResponse(res, err, getRequestContext());
      return;
    }
    next(err);
  };
}

function attachErrorMiddlewareBeforeUserErrorHandlers(app: ExpressAppLike): void {
  if (typeof app.use !== "function") {
    return;
  }
  const errorMw = zaspExpressErrorMiddleware();
  app.use(errorMw);
  // Move our 4-arg error middleware right BEFORE the first user/APM error middleware
  // (e.g., Sentry.setupExpressErrorHandler or custom 500 handlers) so FirewallBlockedError
  // always returns 403 and never pollutes APM error tracking, while non-firewall errors
  // pass through via next(err).
  const stack = app.router?.stack ?? app._router?.stack;
  if (!Array.isArray(stack) || stack.length < 2) {
    return;
  }
  const insertedIdx = stack.findIndex((layer) => layer?.handle === errorMw);
  if (insertedIdx <= 0) {
    return;
  }
  const firstErrorIdx = stack.findIndex(
    (layer, idx) =>
      idx < insertedIdx && typeof layer?.handle === "function" && layer.handle.length === 4,
  );
  if (firstErrorIdx !== -1 && firstErrorIdx < insertedIdx) {
    const [layer] = stack.splice(insertedIdx, 1);
    if (layer) {
      stack.splice(firstErrorIdx, 0, layer);
    }
  }
}

function wrapBodyParserFactory(
  expressMod: ExpressModuleLike,
  key: "json" | "urlencoded",
  defaultContentType: string,
): void {
  const orig = expressMod[key];
  if (typeof orig !== "function" || orig[EXPRESS_PARSER_HOOKED]) {
    return;
  }
  const wrapped: ExpressBodyParserFactory = function zaspWrappedBodyParser(
    options?: ExpressBodyParserOptions,
  ): unknown {
    const userVerify = options?.verify;
    const merged: ExpressBodyParserOptions = {
      ...(options ?? {}),
      verify(
        req: IncomingRequestLike,
        res: ExpressResponseLike,
        buf: Buffer,
        encoding: string,
      ): void {
        const ctx = getRequestContext();
        if (ctx && buf && buf.length > 0) {
          (req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
          const rawCt = String(req.headers?.["content-type"] ?? defaultContentType);
          checkRawBodyBufferPrototypePollution(ctx, "express", rawCt, buf, encoding);
        }
        if (typeof userVerify === "function") {
          userVerify(req, res, buf, encoding);
        }
      },
    };
    return orig(merged);
  };
  wrapped[EXPRESS_PARSER_HOOKED] = true;
  try {
    expressMod[key] = wrapped;
  } catch {
    // Fail open if module exports are frozen/non-writable.
  }
}

export function hookExpressModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): void {
  if (!mod || (typeof mod !== "object" && typeof mod !== "function")) {
    return;
  }
  const expressMod = mod as ExpressModuleLike;
  const appProto = expressMod.application;
  if (!appProto || appProto[EXPRESS_HOOKED] || typeof appProto.handle !== "function") {
    return;
  }
  const compat = checkHookCompatibility("express", { ...compatOpts, mod });
  if (!compat.supported) {
    return;
  }

  wrapBodyParserFactory(expressMod, "json", "application/json");
  wrapBodyParserFactory(expressMod, "urlencoded", "application/x-www-form-urlencoded");

  const origHandle = appProto.handle;

  appProto.handle = function zaspWrappedExpressHandle(
    this: ExpressAppLike,
    req: IncomingRequestLike,
    res: ExpressResponseLike,
    out?: NextFn,
  ): unknown {
    // Attach our 4-arg error middleware lazily on first request so it sits AFTER user routes
    // and BEFORE user/APM 4-arg error handlers (e.g., Sentry).
    if (!this[ERROR_MW_ATTACHED] && typeof this.use === "function") {
      this[ERROR_MW_ATTACHED] = true;
      try {
        attachErrorMiddlewareBeforeUserErrorHandlers(this);
      } catch {
        // Fail open if app does not support late middleware attachment.
      }
    }

    const ctx = new RequestContext({ req });
    getRuntime().stats.recordRequest();
    observeExpressRoute(req, res, ctx);
    const nextOut: NextFn | undefined =
      typeof out === "function"
        ? (err?: unknown) => {
            if (isFirewallBlockedError(err)) {
              sendBlockedResponse(res, err, ctx);
              return;
            }
            out(err);
          }
        : undefined;

    return runWithContext(ctx, () => {
      try {
        checkIngressAccess(ctx, "express");
        checkRequestQueryPrototypePollution(ctx, "express", req.url);
        if (
          req.body !== undefined &&
          !(req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED]
        ) {
          (req as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
          checkParsedObjectPrototypePollution(ctx, "express", req.body, "body");
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          sendBlockedResponse(res, err, ctx);
          return undefined;
        }
      }
      return origHandle.call(this, req, res, nextOut);
    });
  };

  appProto[EXPRESS_HOOKED] = true;
  getRuntime().registerHook("express", compat.version);
}
