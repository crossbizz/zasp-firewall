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
import type { CoreVerdict, WireIngressCheckRequest } from "../wasm.js";

const ALLOW_VERDICT: CoreVerdict = { action: "allow" };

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

/**
 * Evaluate active ingress block lists (IP/CIDR, bot UA, user ID) via `zasp-core`.
 * Zero-cost early return when no ingress rules are active (`!runtime.hasIngressRules`).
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
  let verdict: CoreVerdict;
  try {
    verdict = runSyncBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }

      const wireReq: WireIngressCheckRequest = {
        sink_package: sinkPackage,
        route: ctx.resolvedRoute(),
        method: ctx.method,
        service: runtime.config.service,
        request: ctx.toWireRequest(),
        actor: ctx.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: fastIsoTimestamp(),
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

      return eng.checkIngress(wireReq);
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

  if (verdict.action === "allow") {
    return verdict;
  }

  const ruleId = verdict.rule_id ?? "ingress.blocked";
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
    throw new FirewallBlockedError(ruleId, ctx.requestId);
  }
  return verdict;
}
