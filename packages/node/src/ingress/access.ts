import crypto from "node:crypto";
import { logSafe } from "../config.js";
import {
  type RequestContext,
  isBypassingHooks,
  runSyncBypassingHooks,
} from "../context.js";
import { FirewallBlockedError } from "../errors.js";
import { getFaultInjector, isFirewallBlockedError } from "../fail-open.js";
import { getRuntime } from "../runtime.js";
import { captureAppCallsite, formatDetectionLine } from "../ux.js";
import type {
  CoreVerdict,
  RateLimitVerdict,
  WireIngressCheckRequest,
  WireRateLimitCheckRequest,
} from "../wasm.js";

const ALLOW_VERDICT: CoreVerdict = { action: "allow" };
const ALLOW_RATE_LIMIT: RateLimitVerdict = { action: "allow" };

let cachedIsoSec = -1;
let cachedIsoStr = "1970-01-01T00:00:00.000Z";

function fastIsoTimestamp(): string {
  const sec = Math.floor(Date.now() / 1000);
  if (sec !== cachedIsoSec) {
    cachedIsoSec = sec;
    cachedIsoStr = new Date(sec * 1000).toISOString();
  }
  return cachedIsoStr;
}

export interface IngressAccessOptions {
  userOnly?: boolean;
}

function recordAndMaybeThrow(
  verdict: CoreVerdict | RateLimitVerdict,
  ctx: RequestContext,
  elapsedMs: number,
  defaultRule: string,
  statusCode: number,
): CoreVerdict {
  const runtime = getRuntime();
  if (verdict.action === "allow") {
    return ALLOW_VERDICT;
  }

  const ruleId = verdict.rule_id ?? defaultRule;
  runtime.stats.recordSinkCheck({
    sinkKind: "ingress",
    checked: true,
    detected: verdict.action === "block" || verdict.action === "monitor",
    blocked: verdict.action === "block",
    latencyUs: elapsedMs * 1000,
  });

  if (verdict.action === "block" || verdict.action === "monitor") {
    const line = formatDetectionLine({
      action: verdict.action,
      ruleId,
      method: ctx.method,
      route: ctx.resolvedRoute(),
      callsite: captureAppCallsite(),
      requestId: ctx.requestId,
      agentId: ctx.agentId,
    });
    logSafe("warn", line, runtime.config.zaspToken);
    runtime.notifyReporter();
  }

  if (verdict.action === "block") {
    const retryAfter =
      "retry_after_secs" in verdict ? verdict.retry_after_secs : undefined;
    throw new FirewallBlockedError(
      ruleId,
      ctx.requestId,
      undefined,
      statusCode,
      retryAfter,
    );
  }
  return { action: verdict.action, rule_id: ruleId };
}

/**
 * Evaluate active ingress block lists (IP/CIDR, bot UA, user ID) and route rate limits
 * via `zasp-core`. Zero-cost early return when neither is active (`!runtime.hasIngressRules`).
 * Always fails open on any error other than an intentional `FirewallBlockedError`.
 */
export function checkIngressAccess(
  ctx: RequestContext,
  sinkPackage: string,
  opts: IngressAccessOptions = {},
): CoreVerdict {
  const runtime = getRuntime();
  if (
    !runtime.hasIngressRules ||
    runtime.isKillSwitched() ||
    isBypassingHooks() ||
    runtime.isHookDisabled(sinkPackage)
  ) {
    return ALLOW_VERDICT;
  }

  if (opts.userOnly && !ctx.userId) {
    return ALLOW_VERDICT;
  }

  const eng = runtime.engine;
  if (!eng) {
    return ALLOW_VERDICT;
  }

  const startedMs = performance.now();
  let accessVerdict: CoreVerdict = ALLOW_VERDICT;
  let rlVerdict: RateLimitVerdict = ALLOW_RATE_LIMIT;
  try {
    runSyncBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }

      const route = ctx.resolvedRoute();
      const wireReqMeta = ctx.toWireRequest();
      const wireActorMeta = ctx.toWireActor();
      const tsIso = fastIsoTimestamp();

      if (eng.hasIngressRules()) {
        const wireReq: WireIngressCheckRequest = {
          sink_package: sinkPackage,
          route,
          method: ctx.method,
          service: runtime.config.service,
          request: wireReqMeta,
          actor: wireActorMeta,
          event_id: crypto.randomUUID(),
          timestamp: tsIso,
          now_ms: Date.now(),
        };
        if (!opts.userOnly) {
          if (ctx.clientIp) {
            wireReq.client_ip = ctx.clientIp;
          }
          if (ctx.forwardedFor) {
            wireReq.forwarded_for = ctx.forwardedFor;
          }
          if (ctx.userAgent) {
            wireReq.user_agent = ctx.userAgent;
          }
        }
        if (ctx.userId) {
          wireReq.user_id = ctx.userId;
        }
        accessVerdict = eng.checkIngress(wireReq);
        if (accessVerdict.action === "block") {
          return;
        }
      }

      if (eng.hasRateLimits()) {
        const rlReq: WireRateLimitCheckRequest = {
          route,
          method: ctx.method,
          now_ms: Date.now(),
          user_only: Boolean(opts.userOnly),
          sink_package: sinkPackage,
          service: runtime.config.service,
          request: wireReqMeta,
          actor: wireActorMeta,
          event_id: crypto.randomUUID(),
          timestamp: tsIso,
        };
        if (!opts.userOnly) {
          if (ctx.clientIp) {
            rlReq.client_ip = ctx.clientIp;
          }
          if (ctx.forwardedFor) {
            rlReq.forwarded_for = ctx.forwardedFor;
          }
        }
        if (ctx.userId) {
          rlReq.user_id = ctx.userId;
        }
        rlVerdict = eng.checkRateLimit(rlReq);
      }
    });
  } catch (err) {
    if (isFirewallBlockedError(err)) {
      throw err;
    }
    runtime.internalErrors += 1;
    const name = err instanceof Error ? err.name : typeof err;
    runtime.recordHookFailure(sinkPackage, name);
    logSafe(
      "warn",
      `zasp-firewall fail-open on ${sinkPackage}.ingress: ${name}`,
      runtime.config.zaspToken,
    );
    return ALLOW_VERDICT;
  }

  const elapsedMs = performance.now() - startedMs;
  runtime.recordHookSuccess(sinkPackage);

  if (accessVerdict.action !== "allow") {
    const out = recordAndMaybeThrow(
      accessVerdict,
      ctx,
      elapsedMs,
      "ingress.blocked",
      403,
    );
    if (rlVerdict.action === "allow") {
      return out;
    }
  }
  if (rlVerdict.action !== "allow") {
    return recordAndMaybeThrow(
      rlVerdict,
      ctx,
      elapsedMs,
      "ingress.rate_limit",
      429,
    );
  }
  return ALLOW_VERDICT;
}
