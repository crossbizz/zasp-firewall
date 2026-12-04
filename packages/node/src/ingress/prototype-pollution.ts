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
import type { CoreVerdict, WireInput } from "../wasm.js";

const MAX_INGRESS_PP_BYTES = 64 * 1024;
export const ZASP_BODY_PP_CHECKED = Symbol.for("zasp.firewall.bodyPpChecked.v1");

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

export interface IngressPrototypePollutionParams {
  ctx: RequestContext;
  sinkPackage: string;
  sinkOperation: string;
  dialect: "json" | "query" | "form";
  payload: string;
  inputSource: "query" | "body";
}

/**
 * Ask `zasp-core` whether a structured ingress payload contains a prototype pollution vector.
 * Zero detection logic lives in Node: every decision comes from the Rust/WASM core,
 * with a zero-JSON binary fast path for benign traffic and strict fail-open on errors.
 */
export function checkIngressPrototypePollution(
  params: IngressPrototypePollutionParams,
): CoreVerdict {
  if (isBypassingHooks() || !params.payload) {
    return { action: "allow" };
  }
  if (params.payload.length > MAX_INGRESS_PP_BYTES) {
    return { action: "allow" };
  }

  const runtime = getRuntime();
  if (runtime.isKillSwitched() || runtime.isHookDisabled(params.sinkPackage)) {
    return { action: "allow" };
  }

  const eng = runtime.engine;
  if (!eng) {
    return { action: "allow" };
  }

  const injector = getFaultInjector();
  if (!injector) {
    try {
      if (!eng.quickIngressPpNeeded(params.dialect, params.payload)) {
        return { action: "allow" };
      }
    } catch {
      // Fall through to full error-tracked path.
    }
  }

  const deadlineMs = runtime.getCheckDeadlineMs();
  const startedMs = performance.now();
  let verdict: CoreVerdict;
  try {
    verdict = runSyncBypassingHooks(() => {
      if (injector) {
        injector();
      }

      const inputs: WireInput[] = [
        { source: params.inputSource, path: "raw", value: params.payload },
      ];

      if (
        !eng.quickNeedsFullCheck(
          "ingress",
          params.dialect,
          inputs,
          params.payload,
        )
      ) {
        return { action: "allow" } as CoreVerdict;
      }

      return eng.check({
        inputs,
        sink_kind: "ingress",
        sink_package: params.sinkPackage,
        sink_operation: params.sinkOperation,
        dialect: params.dialect,
        payload: params.payload,
        service: runtime.config.service,
        request: params.ctx.toWireRequest(),
        actor: params.ctx.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: fastIsoTimestamp(),
      });
    });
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

  const ruleId = verdict.rule_id ?? "prototype_pollution";
  runtime.stats.recordSinkCheck({
    sinkKind: "ingress",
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
      : `${params.inputSource}.raw`;
    const line = formatDetectionLine({
      action: verdict.action,
      ruleId,
      method: params.ctx.method,
      route: params.ctx.resolvedRoute(),
      inputSource,
      callsite: captureAppCallsite(),
      requestId: params.ctx.requestId,
      agentId: params.ctx.agentId,
    });
    logSafe("warn", line, runtime.config.zaspToken);
    runtime.notifyReporter();
  }

  if (verdict.action === "block") {
    throw new FirewallBlockedError(ruleId, params.ctx.requestId);
  }

  return verdict;
}

export function checkRequestQueryPrototypePollution(
  ctx: RequestContext,
  sinkPackage: string,
  rawUrl: string | undefined,
): void {
  if (!rawUrl) {
    return;
  }
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0 || qIdx === rawUrl.length - 1) {
    return;
  }
  const rawQuery = rawUrl.slice(qIdx + 1);
  if (!rawQuery) {
    return;
  }
  checkIngressPrototypePollution({
    ctx,
    sinkPackage,
    sinkOperation: "ingress.query",
    dialect: "query",
    payload: rawQuery,
    inputSource: "query",
  });
}

export function checkRawBodyBufferPrototypePollution(
  ctx: RequestContext,
  sinkPackage: string,
  contentType: string,
  buf: Buffer,
  encoding?: string,
): void {
  if (!buf || buf.length === 0 || buf.length > MAX_INGRESS_PP_BYTES) {
    return;
  }
  const ct = contentType.toLowerCase();
  const dialect: "json" | "form" | undefined = ct.includes("json")
    ? "json"
    : ct.includes("x-www-form-urlencoded")
      ? "form"
      : undefined;
  if (!dialect) {
    return;
  }
  const runtime = getRuntime();
  if (
    isBypassingHooks() ||
    runtime.isKillSwitched() ||
    runtime.isHookDisabled(sinkPackage)
  ) {
    return;
  }
  const eng = runtime.engine;
  if (!eng) {
    return;
  }
  if (!getFaultInjector()) {
    try {
      if (!eng.quickIngressPpNeeded(dialect, buf)) {
        return;
      }
    } catch {
      // Fall through to full check.
    }
  }
  const text = buf.toString(
    encoding && Buffer.isEncoding(encoding) ? encoding : "utf8",
  );
  checkIngressPrototypePollution({
    ctx,
    sinkPackage,
    sinkOperation: "ingress.body",
    dialect,
    payload: text,
    inputSource: "body",
  });
}

export function checkRawBodyPrototypePollution(
  ctx: RequestContext,
  sinkPackage: string,
  contentType: string,
  rawBody: string,
): void {
  if (!rawBody) {
    return;
  }
  const ct = contentType.toLowerCase();
  let dialect: "json" | "form" | undefined;
  if (ct.includes("json")) {
    dialect = "json";
  } else if (ct.includes("x-www-form-urlencoded")) {
    dialect = "form";
  } else {
    const trimmed = rawBody.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      dialect = "json";
    }
  }
  if (!dialect) {
    return;
  }
  checkIngressPrototypePollution({
    ctx,
    sinkPackage,
    sinkOperation: "ingress.body",
    dialect,
    payload: rawBody,
    inputSource: "body",
  });
}

export function checkParsedObjectPrototypePollution(
  ctx: RequestContext,
  sinkPackage: string,
  value: unknown,
  inputSource: "query" | "body" = "body",
): void {
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === "string") {
    if (inputSource === "query") {
      checkIngressPrototypePollution({
        ctx,
        sinkPackage,
        sinkOperation: "ingress.query",
        dialect: "query",
        payload: value,
        inputSource: "query",
      });
    } else {
      checkRawBodyPrototypePollution(ctx, sinkPackage, "application/json", value);
    }
    return;
  }
  if (typeof value !== "object") {
    return;
  }
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    return;
  }
  if (!serialized) {
    return;
  }
  checkIngressPrototypePollution({
    ctx,
    sinkPackage,
    sinkOperation: inputSource === "query" ? "ingress.query" : "ingress.body",
    dialect: "json",
    payload: serialized,
    inputSource,
  });
}
