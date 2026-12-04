import diagnosticsChannel from "node:diagnostics_channel";
import { PassThrough, Readable } from "node:stream";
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

const FASTIFY_INSTANCE_HOOKED = Symbol.for("zasp.firewall.fastify.instance.v1");
const FASTIFY_FACTORY_HOOKED = Symbol.for("zasp.firewall.fastify.factory.v1");
const FASTIFY_CHANNEL_SUBSCRIBED = Symbol.for("zasp.firewall.fastify.channel.v1");
const MAX_PREPARSE_BYTES = 64 * 1024;

interface FastifyReplyLike {
  sent?: boolean;
  header?: (name: string, value: string) => FastifyReplyLike;
  code: (statusCode: number) => FastifyReplyLike;
  send: (payload: unknown) => unknown;
}

type FastifyErrorHandler = (
  error: unknown,
  request: IncomingRequestLike,
  reply: FastifyReplyLike,
) => unknown;

interface FastifyInstanceLike {
  addHook: (name: string, fn: (...args: unknown[]) => void) => unknown;
  setErrorHandler: (handler: FastifyErrorHandler) => unknown;
  errorHandler?: FastifyErrorHandler;
  [FASTIFY_INSTANCE_HOOKED]?: boolean;
}

function wrapErrorHandler(fallback?: FastifyErrorHandler): FastifyErrorHandler {
  return function zaspFastifyErrorHandler(
    this: unknown,
    error: unknown,
    request: IncomingRequestLike,
    reply: FastifyReplyLike,
  ): unknown {
    if (isFirewallBlockedError(error)) {
      const ctx = getRequestContext();
      const requestId = error.requestId ?? ctx?.requestId ?? "req_unknown";
      const resolved = resolveBlockedResponse(
        requestId,
        ctx?.resolvedRoute() ?? "",
        ctx?.method ?? "",
        getRuntime().blockHandler,
        error.statusCode ?? 403,
        error.retryAfter,
      );
      if (typeof reply.header === "function") {
        for (const [k, v] of Object.entries(resolved.headers)) {
          if (k.toLowerCase() !== "content-type") {
            reply.header(k, v);
          }
        }
      }
      return reply.code(resolved.status).send(resolved.body);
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

  app.addHook("onRequest", (rawReq, _reply, rawDone) => {
    const request = rawReq as IncomingRequestLike;
    const done = rawDone as (err?: unknown) => void;
    if (getRequestContext()) {
      done();
      return;
    }
    const ctx = new RequestContext({ req: request });
    const runtime = getRuntime();
    runtime.stats.recordRequest();
    const matchedTemplate = request.routeOptions?.url ?? request.routerPath;
    if (matchedTemplate) {
      runtime.discovery.recordRoute(ctx.method, matchedTemplate, true);
    }
    runWithContext(ctx, () => {
      try {
        checkIngressAccess(ctx, "fastify");
        checkRequestQueryPrototypePollution(ctx, "fastify", request.url);
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          done(err);
          return;
        }
      }
      done();
    });
  });

  app.addHook("preParsing", (rawReq, _reply, rawPayload, rawDone) => {
    const request = rawReq as IncomingRequestLike;
    const payload = rawPayload as NodeJS.ReadableStream | undefined;
    const done = rawDone as (err?: unknown, stream?: NodeJS.ReadableStream) => void;
    const ctx = getRequestContext();
    if (!ctx || !payload || typeof payload.on !== "function") {
      done(null, payload);
      return;
    }
    if (ctx.method === "GET" || ctx.method === "HEAD" || ctx.method === "OPTIONS") {
      done(null, payload);
      return;
    }
    const ct = String(request.headers?.["content-type"] ?? "").toLowerCase();
    if (!ct.includes("json") && !ct.includes("x-www-form-urlencoded")) {
      done(null, payload);
      return;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    let passthrough: PassThrough | undefined;

    const onData = (chunk: Buffer | string): void => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (passthrough) {
        passthrough.write(buf);
        return;
      }
      totalBytes += buf.length;
      if (totalBytes > MAX_PREPARSE_BYTES) {
        passthrough = new PassThrough();
        for (const prev of chunks) {
          passthrough.write(prev);
        }
        chunks.length = 0;
        passthrough.write(buf);
        if (!settled) {
          settled = true;
          done(null, passthrough);
        }
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (passthrough) {
        passthrough.end();
        return;
      }
      if (settled) {
        return;
      }
      settled = true;
      const full = Buffer.concat(chunks);
      (request as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
      try {
        if (full.length > 0) {
          checkRawBodyBufferPrototypePollution(ctx, "fastify", ct, full);
        }
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          done(err);
          return;
        }
      }
      done(null, Readable.from(full.length > 0 ? [full] : []));
    };

    const onError = (err: unknown): void => {
      if (passthrough) {
        passthrough.destroy(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      if (!settled) {
        settled = true;
        done(err);
      }
    };

    payload.on("data", onData);
    payload.on("end", onEnd);
    payload.on("error", onError);
  });

  app.addHook("preHandler", (rawReq, _reply, rawDone) => {
    const request = rawReq as IncomingRequestLike;
    const done = rawDone as (err?: unknown) => void;
    const ctx = getRequestContext();
    if (
      ctx &&
      request.body !== undefined &&
      !(request as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED]
    ) {
      (request as Record<symbol, unknown>)[ZASP_BODY_PP_CHECKED] = true;
      try {
        checkParsedObjectPrototypePollution(ctx, "fastify", request.body, "body");
      } catch (err) {
        if (isFirewallBlockedError(err)) {
          done(err);
          return;
        }
      }
    }
    done();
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
