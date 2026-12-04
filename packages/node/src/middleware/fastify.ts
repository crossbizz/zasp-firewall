import diagnosticsChannel from "node:diagnostics_channel";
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

const FASTIFY_INSTANCE_HOOKED = Symbol.for("zasp.firewall.fastify.instance.v1");
const FASTIFY_FACTORY_HOOKED = Symbol.for("zasp.firewall.fastify.factory.v1");
const FASTIFY_CHANNEL_SUBSCRIBED = Symbol.for("zasp.firewall.fastify.channel.v1");

interface FastifyReplyLike {
  sent?: boolean;
  code: (statusCode: number) => FastifyReplyLike;
  send: (payload: unknown) => unknown;
}

type FastifyErrorHandler = (
  error: unknown,
  request: IncomingRequestLike,
  reply: FastifyReplyLike,
) => unknown;

interface FastifyInstanceLike {
  addHook: (
    name: string,
    fn: (
      request: IncomingRequestLike,
      reply: FastifyReplyLike,
      done: (err?: unknown) => void,
    ) => void,
  ) => unknown;
  setErrorHandler: (handler: FastifyErrorHandler) => unknown;
  errorHandler?: FastifyErrorHandler;
  [FASTIFY_INSTANCE_HOOKED]?: boolean;
}

function buildBlockedReply(
  err: { requestId?: string },
  ctx: RequestContext | undefined,
): { status: number; body: Record<string, unknown> } {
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
      // Fall back to default 403 response if user onBlock fails.
    }
  }
  return { status, body };
}

function wrapErrorHandler(fallback?: FastifyErrorHandler): FastifyErrorHandler {
  return function zaspFastifyErrorHandler(
    this: unknown,
    error: unknown,
    request: IncomingRequestLike,
    reply: FastifyReplyLike,
  ): unknown {
    if (isFirewallBlockedError(error)) {
      const { status, body } = buildBlockedReply(error, getRequestContext());
      return reply.code(status).send(body);
    }
    if (typeof fallback === "function") {
      return fallback.call(this, error, request, reply);
    }
    throw error;
  };
}

export function attachFastifyHooks(instance: unknown): void {
  if (!instance || typeof instance !== "object") {
    return;
  }
  const app = instance as FastifyInstanceLike;
  if (
    app[FASTIFY_INSTANCE_HOOKED] ||
    typeof app.addHook !== "function" ||
    typeof app.setErrorHandler !== "function"
  ) {
    return;
  }
  app[FASTIFY_INSTANCE_HOOKED] = true;

  app.addHook("onRequest", (request, _reply, done) => {
    if (getRequestContext()) {
      done();
      return;
    }
    const ctx = new RequestContext({ req: request });
    getRuntime().stats.recordRequest();
    runWithContext(ctx, () => {
      done();
    });
  });

  const origSetErrorHandler = app.setErrorHandler.bind(app);
  const defaultHandler = typeof app.errorHandler === "function" ? app.errorHandler : undefined;
  origSetErrorHandler(wrapErrorHandler(defaultHandler));

  app.setErrorHandler = function zaspSetErrorHandler(handler: FastifyErrorHandler): unknown {
    return origSetErrorHandler(wrapErrorHandler(handler));
  };

  getRuntime().registerHook("fastify");
}

export function zaspFastifyPlugin(
  instance: FastifyInstanceLike,
  _opts: unknown,
  done: (err?: unknown) => void,
): void {
  try {
    attachFastifyHooks(instance);
  } catch {
    // Fail open.
  }
  done();
}
(zaspFastifyPlugin as unknown as Record<symbol, unknown>)[
  Symbol.for("skip-override")
] = true;

export function installFastifyChannelHook(): void {
  const g = globalThis as Record<symbol, unknown>;
  if (g[FASTIFY_CHANNEL_SUBSCRIBED]) {
    return;
  }
  g[FASTIFY_CHANNEL_SUBSCRIBED] = true;

  try {
    diagnosticsChannel.subscribe("fastify.initialization", (message: unknown) => {
      if (message && typeof message === "object" && "fastify" in message) {
        try {
          attachFastifyHooks((message as { fastify: unknown }).fastify);
        } catch {
          // Fail open.
        }
      }
    });
    getRuntime().registerHook("fastify");
  } catch {
    // Fail open if diagnostics_channel is unavailable.
  }
}

export function hookFastifyModule(
  mod: unknown,
  compatOpts: HookCompatCheckOptions = {},
): unknown {
  if (typeof mod !== "function") {
    return mod;
  }
  const factory = mod as ((...args: unknown[]) => unknown) &
    Record<string | symbol, unknown>;
  if (factory[FASTIFY_FACTORY_HOOKED]) {
    return factory;
  }
  const compat = checkHookCompatibility("fastify", { ...compatOpts, mod });
  if (!compat.supported) {
    return mod;
  }

  const wrapped = function zaspWrappedFastify(this: unknown, ...args: unknown[]): unknown {
    const instance = factory.apply(this, args);
    try {
      attachFastifyHooks(instance);
    } catch {
      // Fail open.
    }
    return instance;
  } as ((...args: unknown[]) => unknown) & Record<string | symbol, unknown>;

  Object.assign(wrapped, factory);
  wrapped.fastify = wrapped;
  wrapped.default = wrapped;
  wrapped[FASTIFY_FACTORY_HOOKED] = true;
  getRuntime().registerHook("fastify", compat.version);
  return wrapped;
}
