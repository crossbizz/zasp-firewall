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
import { getRuntime } from "../runtime.js";

const EXPRESS_HOOKED = Symbol.for("zasp.firewall.express.hooked.v1");
const ERROR_MW_ATTACHED = Symbol.for("zasp.firewall.express.errorMw.v1");

interface ExpressResponseLike {
  headersSent?: boolean;
  status: (code: number) => ExpressResponseLike;
  json: (body: unknown) => unknown;
}

type NextFn = (err?: unknown) => void;

interface ExpressAppLike {
  handle?: (req: IncomingRequestLike, res: ExpressResponseLike, out?: NextFn) => unknown;
  use?: (...handlers: unknown[]) => unknown;
  [ERROR_MW_ATTACHED]?: boolean;
  [EXPRESS_HOOKED]?: boolean;
}

interface ExpressModuleLike {
  application?: ExpressAppLike;
}

function sendBlockedResponse(
  res: ExpressResponseLike,
  err: { requestId?: string },
  ctx: RequestContext | undefined,
): void {
  if (res.headersSent) {
    return;
  }
  const requestId = err.requestId ?? ctx?.requestId ?? "req_unknown";
  let status = 403;
  let body: Record<string, unknown> = {
    error: "request_blocked",
    request_id: requestId,
  };

  const customHandler = getRuntime().blockHandler;
  if (customHandler) {
    try {
      const result = customHandler({
        requestId,
        route: ctx?.resolvedRoute() ?? "",
        method: ctx?.method ?? "",
      });
      if (result && typeof result === "object" && !Array.isArray(result)) {
        const obj = result as Record<string, unknown>;
        if (typeof obj.status === "number" && obj.body && typeof obj.body === "object") {
          status = obj.status;
          body = obj.body as Record<string, unknown>;
        } else {
          body = obj;
        }
      }
    } catch {
      // Fall back to default 403 payload if user handler fails.
    }
  }

  res.status(status).json(body);
}

export function zaspExpressMiddleware() {
  return function zaspMiddleware(
    req: IncomingRequestLike,
    _res: ExpressResponseLike,
    next: NextFn,
  ): void {
    if (getRequestContext()) {
      next();
      return;
    }
    const ctx = new RequestContext({ req });
    getRuntime().stats.recordRequest();
    runWithContext(ctx, () => {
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

  const origHandle = appProto.handle;

  appProto.handle = function zaspWrappedExpressHandle(
    this: ExpressAppLike,
    req: IncomingRequestLike,
    res: ExpressResponseLike,
    out?: NextFn,
  ): unknown {
    // Attach our 4-arg error middleware lazily on first request so it sits AFTER all user routes.
    if (!this[ERROR_MW_ATTACHED] && typeof this.use === "function") {
      this[ERROR_MW_ATTACHED] = true;
      try {
        this.use(zaspExpressErrorMiddleware());
      } catch {
        // Fail open if app does not support late middleware attachment.
      }
    }

    const ctx = new RequestContext({ req });
    getRuntime().stats.recordRequest();
    const wrappedOut: NextFn = (err?: unknown) => {
      if (isFirewallBlockedError(err)) {
        sendBlockedResponse(res, err, ctx);
        return;
      }
      if (typeof out === "function") {
        out(err);
      }
    };

    return runWithContext(ctx, () => origHandle.call(this, req, res, wrappedOut));
  };

  appProto[EXPRESS_HOOKED] = true;
  getRuntime().registerHook("express", compat.version);
}
