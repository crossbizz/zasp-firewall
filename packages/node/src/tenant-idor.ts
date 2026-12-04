import crypto from "node:crypto";
import { logSafe } from "./config.js";
import {
  getRequestContext,
  isBypassingHooks,
  runSyncBypassingHooks,
} from "./context.js";
import { FirewallBlockedError } from "./errors.js";
import { getFaultInjector, isFirewallBlockedError } from "./fail-open.js";
import { getRuntime } from "./runtime.js";
import { captureAppCallsite, formatDetectionLine } from "./ux.js";
import type { CoreVerdict, WireTenantIdorCheckRequest } from "./wasm.js";

const ALLOW_VERDICT: CoreVerdict = { action: "allow" };

export interface TenantIdorParams {
  sql: string;
  dialect?: string;
  sinkPackage: string;
  sinkOperation: string;
  params?: string[];
  namedParams?: Record<string, string>;
}

function coerceParam(val: unknown): string {
  if (val === null || val === undefined) {
    return "";
  }
  return String(val);
}

/** Normalize positional or named SQL parameters from Node DB driver call arguments. */
export function normalizeSqlParams(
  raw: unknown,
): { params?: string[]; namedParams?: Record<string, string> } {
  if (raw === null || raw === undefined) {
    return {};
  }
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      return {};
    }
    if (
      raw.length === 1 &&
      raw[0] &&
      typeof raw[0] === "object" &&
      !Array.isArray(raw[0]) &&
      !(raw[0] instanceof Date) &&
      !(raw[0] instanceof Uint8Array)
    ) {
      const obj = raw[0] as Record<string, unknown>;
      const named: Record<string, string> = {};
      for (const [k, v] of Object.entries(obj)) {
        named[k] = coerceParam(v);
      }
      return { namedParams: named };
    }
    return { params: raw.map(coerceParam) };
  }
  if (typeof raw === "object" && !(raw instanceof Date) && !(raw instanceof Uint8Array)) {
    const named: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      named[k] = coerceParam(v);
    }
    return { namedParams: named };
  }
  return { params: [coerceParam(raw)] };
}

/**
 * Evaluate `sql` for Tenant IDOR violations via `zasp-core`.
 * Zero-cost early return when `!runtime.hasTenantIdorRules` or `setTenant()` was not called.
 * Fails open on every error other than an intentional `FirewallBlockedError`.
 */
export function checkTenantIdor(args: TenantIdorParams): CoreVerdict {
  const runtime = getRuntime();
  if (
    !runtime.hasTenantIdorRules ||
    runtime.isKillSwitched() ||
    isBypassingHooks() ||
    runtime.isHookDisabled(args.sinkPackage)
  ) {
    return ALLOW_VERDICT;
  }

  const ctx = getRequestContext();
  if (!ctx || !ctx.tenantId || !args.sql) {
    return ALLOW_VERDICT;
  }

  const eng = runtime.engine;
  if (!eng) {
    return ALLOW_VERDICT;
  }

  const startedMs = performance.now();
  let verdict: CoreVerdict = ALLOW_VERDICT;
  try {
    verdict = runSyncBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      const req: WireTenantIdorCheckRequest = {
        sql: args.sql,
        dialect: args.dialect,
        tenant_id: ctx.tenantId,
        params: args.params,
        named_params: args.namedParams,
        sink_package: args.sinkPackage,
        sink_operation: args.sinkOperation,
        service: runtime.config.service,
        request: ctx.toWireRequest(),
        actor: ctx.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
      };
      return eng.checkTenantIdor(req);
    });
  } catch (err) {
    if (isFirewallBlockedError(err)) {
      throw err;
    }
    runtime.internalErrors += 1;
    const name = err instanceof Error ? err.name : typeof err;
    runtime.recordHookFailure(args.sinkPackage, name);
    logSafe(
      "warn",
      `zasp-firewall fail-open on ${args.sinkPackage}.tenant_idor: ${name}`,
      runtime.config.zaspToken,
    );
    return ALLOW_VERDICT;
  }

  const elapsedMs = performance.now() - startedMs;
  runtime.recordHookSuccess(args.sinkPackage);

  if (verdict.action === "allow") {
    return ALLOW_VERDICT;
  }

  const ruleId = verdict.rule_id ?? "tenant_idor";
  runtime.stats.recordSinkCheck({
    sinkKind: "sql",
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
