import crypto from "node:crypto";
import { logSafe } from "./config.js";
import {
  enterSyncBypass,
  exitSyncBypass,
  getRequestContext,
  isBypassingHooks,
} from "./context.js";
import { FirewallBlockedError } from "./errors.js";
import { getRuntime } from "./runtime.js";
import { captureAppCallsite, formatDetectionLine } from "./ux.js";
import type { CoreVerdict } from "./wasm.js";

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

export type FaultInjector = () => void;

const FAULT_KEY = Symbol.for("zasp.firewall.faultInjector.v1");

export function setFaultInjector(injector: FaultInjector | undefined): void {
  (globalThis as Record<symbol, unknown>)[FAULT_KEY] = injector;
}

export function getFaultInjector(): FaultInjector | undefined {
  return (globalThis as Record<symbol, unknown>)[FAULT_KEY] as
    | FaultInjector
    | undefined;
}

export interface SinkCheckParams {
  sinkKind: string;
  sinkPackage: string;
  sinkOperation: string;
  payload: string;
  dialect?: string;
  argv?: string[];
  resolvedIps?: string[];
}

export function checkSink(params: SinkCheckParams): CoreVerdict {
  if (isBypassingHooks()) {
    return { action: "allow" };
  }

  const runtime = getRuntime();
  if (runtime.isKillSwitched() || runtime.isHookDisabled(params.sinkPackage)) {
    return { action: "allow" };
  }

  const ctx = getRequestContext();
  if (!ctx || (!params.payload && (!params.argv || params.argv.length === 0))) {
    return { action: "allow" };
  }

  const eng = runtime.engine;
  if (!eng) {
    return { action: "allow" };
  }

  const deadlineMs = runtime.getCheckDeadlineMs();
  const startedMs = performance.now();
  let verdict: CoreVerdict;
  const prevBypass = enterSyncBypass();
  try {
    const injector = getFaultInjector();
    if (injector) {
      injector();
    }

    const inputs = ctx.collectInputs();
    if (inputs.length === 0) {
      verdict = { action: "allow" };
    } else if (
      !params.argv &&
      !params.resolvedIps &&
      !eng.quickNeedsFullCheck(params.sinkKind, params.dialect, inputs, params.payload)
    ) {
      verdict = { action: "allow" };
    } else {
      verdict = eng.check({
        inputs,
        sink_kind: params.sinkKind,
        sink_package: params.sinkPackage,
        sink_operation: params.sinkOperation,
        dialect: params.dialect,
        payload: params.payload,
        argv: params.argv,
        resolved_ips: params.resolvedIps,
        service: runtime.config.service,
        request: ctx.toWireRequest(),
        actor: ctx.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: fastIsoTimestamp(),
      });
    }
  } catch (err) {
    if (isFirewallBlockedError(err)) {
      throw err;
    }
    runtime.internalErrors += 1;
    const name = err instanceof Error ? err.name : typeof err;
    runtime.recordHookFailure(params.sinkPackage, name);
    logSafe(
      "warn",
      `zasp-firewall fail-open on ${params.sinkPackage}.${params.sinkOperation}: ${name}`,
      runtime.config.zaspToken,
    );
    return { action: "allow" };
  } finally {
    exitSyncBypass(prevBypass);
  }

  const elapsedMs = performance.now() - startedMs;
  if (deadlineMs > 0 && elapsedMs > deadlineMs) {
    runtime.checksTimedOut += 1;
    runtime.recordHookFailure(params.sinkPackage, "deadline_exceeded");
    logSafe(
      "warn",
      `zasp-firewall check deadline exceeded on ${params.sinkPackage}.${params.sinkOperation} (${elapsedMs.toFixed(2)}ms > ${deadlineMs.toFixed(2)}ms); failing open`,
      runtime.config.zaspToken,
    );
    return { action: "allow" };
  }

  runtime.recordHookSuccess(params.sinkPackage);

  const ruleId = verdict.rule_id ?? "unknown";
  runtime.stats.recordSinkCheck({
    sinkKind: params.sinkKind,
    checked: true,
    detected:
      verdict.action === "block" ||
      verdict.action === "monitor" ||
      verdict.action === "redact",
    blocked: verdict.action === "block",
    latencyUs: elapsedMs * 1000,
  });
  if (verdict.action === "block" || verdict.action === "monitor") {
    const inputSource = verdict.input_source
      ? `${verdict.input_source.source}.${verdict.input_source.path}`
      : undefined;
    const line = formatDetectionLine({
      action: verdict.action,
      ruleId,
      method: ctx.method,
      route: ctx.resolvedRoute(),
      inputSource,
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

export function isFirewallBlockedError(err: unknown): err is FirewallBlockedError {
  return (
    err instanceof FirewallBlockedError ||
    (typeof err === "object" &&
      err !== null &&
      (err as { name?: unknown }).name === "FirewallBlockedError")
  );
}
