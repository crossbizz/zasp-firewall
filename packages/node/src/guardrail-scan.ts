import crypto from "node:crypto";
import { logSafe } from "./config.js";
import {
  getRequestContext,
  isBypassingHooks,
  runBypassingHooks,
} from "./context.js";
import { FirewallBlockedError } from "./errors.js";
import { getFaultInjector, isFirewallBlockedError } from "./fail-open.js";
import { getRuntime } from "./runtime.js";
import { captureAppCallsite, formatDetectionLine } from "./ux.js";
import type { CoreVerdict, StreamChunkResult, WasmStreamScanner } from "./wasm.js";

export type GuardrailDirection = "input" | "output" | "tool_result";

export interface ScanTextParams {
  direction: GuardrailDirection;
  text: string;
  sinkPackage: string;
  sinkOperation: string;
  provider?: string;
  model?: string;
}

export interface ScanTextOutcome {
  text: string;
  verdict: CoreVerdict;
}

export function scanText(params: ScanTextParams): ScanTextOutcome {
  if (!params.text || isBypassingHooks()) {
    return { text: params.text, verdict: { action: "allow" } };
  }

  const runtime = getRuntime();
  if (runtime.isKillSwitched() || runtime.isHookDisabled(params.sinkPackage)) {
    return { text: params.text, verdict: { action: "allow" } };
  }

  const eng = runtime.engine;
  if (!eng) {
    return { text: params.text, verdict: { action: "allow" } };
  }

  const ctx = getRequestContext();
  const requestId = ctx?.requestId ?? "no-request";
  const deadlineMs = runtime.getCheckDeadlineMs();
  const startedNs = process.hrtime.bigint();

  let verdict: CoreVerdict;
  try {
    verdict = runBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      return eng.scanText({
        direction: params.direction,
        text: params.text,
        sink_package: params.sinkPackage,
        sink_operation: params.sinkOperation,
        provider: params.provider,
        model: params.model,
        agent_id: ctx?.agentId,
        service: runtime.config.service,
        request: ctx?.toWireRequest(),
        actor: ctx?.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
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
    return { text: params.text, verdict: { action: "allow" } };
  }

  const elapsedMs = Number(process.hrtime.bigint() - startedNs) / 1_000_000;
  if (deadlineMs > 0 && elapsedMs > deadlineMs) {
    runtime.checksTimedOut += 1;
    runtime.recordHookFailure(params.sinkPackage, "deadline_exceeded");
    logSafe(
      "warn",
      `zasp-firewall check deadline exceeded on ${params.sinkPackage}.${params.sinkOperation} (${elapsedMs.toFixed(2)}ms > ${deadlineMs.toFixed(2)}ms); failing open`,
      runtime.config.zaspToken,
    );
    return { text: params.text, verdict: { action: "allow" } };
  }

  runtime.recordHookSuccess(params.sinkPackage);
  const ruleId = verdict.rule_id ?? "unknown";
  runtime.stats.recordSinkCheck({
    sinkKind: "llm",
    checked: true,
    detected:
      verdict.action === "block" ||
      verdict.action === "redact" ||
      verdict.action === "monitor",
    blocked: verdict.action === "block",
    latencyUs: elapsedMs * 1000,
  });
  if (
    verdict.action === "block" ||
    verdict.action === "redact" ||
    verdict.action === "monitor"
  ) {
    const line = formatDetectionLine({
      action: verdict.action,
      ruleId,
      method: ctx?.method,
      route: ctx?.resolvedRoute() || `llm:${params.provider ?? params.sinkPackage}`,
      inputSource: `llm.${params.direction}`,
      callsite: captureAppCallsite(),
      requestId,
      agentId: ctx?.agentId,
    });
    logSafe("warn", line, runtime.config.zaspToken);
    runtime.notifyReporter();
  }

  if (verdict.action === "block") {
    throw new FirewallBlockedError(ruleId, requestId);
  }

  const effective =
    verdict.action === "redact" && typeof verdict.redacted_text === "string"
      ? verdict.redacted_text
      : params.text;

  return { text: effective, verdict };
}

export interface StreamScannerParams {
  direction?: GuardrailDirection;
  sinkPackage: string;
  sinkOperation: string;
  provider?: string;
  model?: string;
}

export class FailOpenStreamScanner {
  private readonly direction: GuardrailDirection;
  private readonly sinkPackage: string;
  private readonly provider?: string;
  private scanner: WasmStreamScanner | undefined;
  private failedOpen = false;

  public constructor(params: StreamScannerParams) {
    this.direction = params.direction ?? "output";
    this.sinkPackage = params.sinkPackage;
    this.provider = params.provider;

    const runtime = getRuntime();
    if (runtime.isKillSwitched() || runtime.isHookDisabled(this.sinkPackage)) {
      this.failedOpen = true;
      return;
    }

    const eng = runtime.engine;
    if (!eng) {
      this.failedOpen = true;
      return;
    }

    try {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      this.scanner = eng.createStreamScanner(this.direction);
    } catch (err) {
      runtime.internalErrors += 1;
      const name = err instanceof Error ? err.name : typeof err;
      runtime.recordHookFailure(this.sinkPackage, name);
      this.failedOpen = true;
    }
  }

  public pushChunk(chunk: string): string {
    if (!chunk) {
      return "";
    }
    if (this.failedOpen || !this.scanner) {
      return chunk;
    }
    const runtime = getRuntime();
    if (runtime.isKillSwitched() || runtime.isHookDisabled(this.sinkPackage)) {
      return chunk;
    }
    const requestId = getRequestContext()?.requestId ?? "no-request";
    let res: StreamChunkResult;
    try {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      res = this.scanner.pushChunk(chunk);
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        throw err;
      }
      runtime.internalErrors += 1;
      const name = err instanceof Error ? err.name : typeof err;
      runtime.recordHookFailure(this.sinkPackage, name);
      this.failedOpen = true;
      return chunk;
    }
    return this.handleResult(res, requestId);
  }

  public finish(): string {
    if (this.failedOpen || !this.scanner) {
      return "";
    }
    const requestId = getRequestContext()?.requestId ?? "no-request";
    let res: StreamChunkResult;
    try {
      res = this.scanner.finish();
    } catch (err) {
      if (isFirewallBlockedError(err)) {
        throw err;
      }
      const runtime = getRuntime();
      runtime.internalErrors += 1;
      const name = err instanceof Error ? err.name : typeof err;
      runtime.recordHookFailure(this.sinkPackage, name);
      this.failedOpen = true;
      return "";
    } finally {
      this.free();
    }
    return this.handleResult(res, requestId);
  }

  public free(): void {
    if (this.scanner) {
      try {
        this.scanner.free();
      } catch {
        // Ignore double-free.
      }
      this.scanner = undefined;
    }
  }

  private handleResult(res: StreamChunkResult, requestId: string): string {
    const runtime = getRuntime();
    const ruleId = res.rule_id ?? "unknown";
    if (
      res.action === "block" ||
      res.action === "redact" ||
      res.action === "monitor"
    ) {
      logSafe(
        "warn",
        `zasp-firewall ${res.action.toUpperCase()} ${ruleId} · llm:${this.provider ?? this.sinkPackage} (${this.direction}:stream) · ${requestId}`,
        runtime.config.zaspToken,
      );
      runtime.notifyReporter();
    }
    if (res.action === "block") {
      this.free();
      throw new FirewallBlockedError(ruleId, requestId);
    }
    return res.output;
  }
}

export function createStreamScanner(
  params: StreamScannerParams,
): FailOpenStreamScanner {
  return new FailOpenStreamScanner(params);
}
