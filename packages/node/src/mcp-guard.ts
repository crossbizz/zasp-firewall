import crypto from "node:crypto";
import path from "node:path";
import { logSafe } from "./config.js";
import {
  getRequestContext,
  isBypassingHooks,
  runBypassingHooks,
} from "./context.js";
import { getFaultInjector } from "./fail-open.js";
import { getRuntime } from "./runtime.js";
import type {
  CoreVerdict,
  McpListToolsOutcome,
  WireMcpToolListItem,
} from "./wasm.js";

const MAX_ARGUMENT_SCAN_BYTES = 64 * 1024;

export function extractStdioIdentity(command: unknown): string {
  if (typeof command !== "string" || !command.trim()) {
    return "unknown-stdio";
  }
  const normalized = command.trim().replace(/\\/g, "/");
  const base = path.posix.basename(normalized).trim();
  return base || "unknown-stdio";
}

export function extractHttpIdentity(url: unknown): string {
  if (!url) {
    return "unknown-http";
  }
  try {
    const parsed = url instanceof URL ? url : new URL(String(url));
    return parsed.host || "unknown-http";
  } catch {
    return "unknown-http";
  }
}

export function safeSerializeArguments(args: unknown): string | undefined {
  if (args === undefined || args === null) {
    return undefined;
  }
  try {
    const raw = typeof args === "string" ? args : JSON.stringify(args);
    if (!raw) {
      return undefined;
    }
    return raw.length > MAX_ARGUMENT_SCAN_BYTES
      ? raw.slice(0, MAX_ARGUMENT_SCAN_BYTES)
      : raw;
  } catch {
    return undefined;
  }
}

export function extractSchemaDescriptions(inputSchema: unknown): string[] {
  const out: string[] = [];
  if (!inputSchema || typeof inputSchema !== "object") {
    return out;
  }

  function walk(node: unknown, depth: number): void {
    if (depth > 6 || out.length >= 64 || !node || typeof node !== "object") {
      return;
    }
    const rec = node as Record<string, unknown>;
    if (typeof rec.description === "string" && rec.description.trim()) {
      out.push(rec.description);
    }
    if (rec.properties && typeof rec.properties === "object") {
      for (const prop of Object.values(rec.properties as Record<string, unknown>)) {
        walk(prop, depth + 1);
      }
    }
    for (const key of ["items", "additionalProperties"]) {
      if (rec[key] && typeof rec[key] === "object") {
        walk(rec[key], depth + 1);
      }
    }
    for (const key of ["anyOf", "oneOf", "allOf"]) {
      const arr = rec[key];
      if (Array.isArray(arr)) {
        for (const item of arr) {
          walk(item, depth + 1);
        }
      }
    }
  }

  walk(inputSchema, 0);
  return out;
}

export interface AuthorizeMcpToolParams {
  serverIdentity: string;
  toolName: string;
  sinkPackage?: string;
  sinkOperation?: string;
  role?: string;
  toolDescription?: string;
  schemaDescriptions?: string[];
  arguments?: unknown;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  openWorldHint?: boolean;
}

export interface AuthorizeMcpToolOutcome {
  verdict: CoreVerdict;
  requestId: string;
}

export function authorizeMcpTool(
  params: AuthorizeMcpToolParams,
): AuthorizeMcpToolOutcome {
  const ctx = getRequestContext();
  const requestId = ctx?.requestId ?? "no-request";
  if (isBypassingHooks()) {
    return { verdict: { action: "allow" }, requestId };
  }

  const sinkPkg = params.sinkPackage ?? "@modelcontextprotocol/sdk";
  const sinkOp = params.sinkOperation ?? "call_tool";
  const runtime = getRuntime();
  if (runtime.isKillSwitched() || runtime.isHookDisabled(sinkPkg)) {
    return { verdict: { action: "allow" }, requestId };
  }

  const eng = runtime.engine;
  if (!eng) {
    return { verdict: { action: "allow" }, requestId };
  }

  const effectiveRole = params.role ?? ctx?.userRole;
  const deadlineMs = runtime.getCheckDeadlineMs();
  const startedNs = process.hrtime.bigint();

  let verdict: CoreVerdict;
  try {
    verdict = runBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      return eng.authorizeMcpTool({
        server_identity: params.serverIdentity || "unknown-mcp-server",
        tool_name: params.toolName || "",
        role: effectiveRole,
        tool_description: params.toolDescription,
        schema_descriptions: params.schemaDescriptions,
        arguments_text: safeSerializeArguments(params.arguments),
        read_only_hint: params.readOnlyHint,
        destructive_hint: params.destructiveHint,
        open_world_hint: params.openWorldHint,
        sink_package: sinkPkg,
        sink_operation: sinkOp,
        service: runtime.config.service,
        request: ctx?.toWireRequest(),
        actor: ctx?.toWireActor(),
        event_id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
      });
    });
  } catch (err) {
    runtime.internalErrors += 1;
    const name = err instanceof Error ? err.name : typeof err;
    runtime.recordHookFailure(sinkPkg, name);
    logSafe(
      "warn",
      `zasp-firewall fail-open on ${sinkPkg}.${sinkOp}: ${name}`,
      runtime.config.zaspToken,
    );
    return { verdict: { action: "allow" }, requestId };
  }

  const elapsedMs = Number(process.hrtime.bigint() - startedNs) / 1_000_000;
  if (deadlineMs > 0 && elapsedMs > deadlineMs) {
    runtime.checksTimedOut += 1;
    runtime.recordHookFailure(sinkPkg, "deadline_exceeded");
    logSafe(
      "warn",
      `zasp-firewall check deadline exceeded on ${sinkPkg}.${sinkOp} (${elapsedMs.toFixed(2)}ms > ${deadlineMs.toFixed(2)}ms); failing open`,
      runtime.config.zaspToken,
    );
    return { verdict: { action: "allow" }, requestId };
  }

  runtime.recordHookSuccess(sinkPkg);
  if (
    verdict.action === "block" ||
    verdict.action === "redact" ||
    verdict.action === "monitor"
  ) {
    const ruleId = verdict.rule_id ?? "mcp";
    logSafe(
      "warn",
      `zasp-firewall ${verdict.action.toUpperCase()} ${ruleId} · mcp:${params.serverIdentity}:${params.toolName} · ${requestId}`,
      runtime.config.zaspToken,
    );
    runtime.notifyReporter();
  }

  return { verdict, requestId };
}

export interface EvaluateMcpToolListParams {
  serverIdentity: string;
  tools: WireMcpToolListItem[];
  sinkPackage?: string;
  sinkOperation?: string;
  role?: string;
}

export function evaluateMcpToolList(
  params: EvaluateMcpToolListParams,
): McpListToolsOutcome | undefined {
  if (!params.tools.length || isBypassingHooks()) {
    return undefined;
  }

  const sinkPkg = params.sinkPackage ?? "@modelcontextprotocol/sdk";
  const sinkOp = params.sinkOperation ?? "list_tools";
  const runtime = getRuntime();
  if (runtime.isKillSwitched() || runtime.isHookDisabled(sinkPkg)) {
    return undefined;
  }

  const eng = runtime.engine;
  if (!eng) {
    return undefined;
  }

  const ctx = getRequestContext();
  const requestId = ctx?.requestId ?? "no-request";
  const effectiveRole = params.role ?? ctx?.userRole;
  const deadlineMs = runtime.getCheckDeadlineMs();
  const startedNs = process.hrtime.bigint();

  let outcome: McpListToolsOutcome;
  try {
    outcome = runBypassingHooks(() => {
      const injector = getFaultInjector();
      if (injector) {
        injector();
      }
      return eng.evaluateMcpToolList({
        server_identity: params.serverIdentity || "unknown-mcp-server",
        tools: params.tools,
        role: effectiveRole,
        sink_package: sinkPkg,
        sink_operation: sinkOp,
        service: runtime.config.service,
        request: ctx?.toWireRequest(),
        actor: ctx?.toWireActor(),
        timestamp: new Date().toISOString(),
      });
    });
  } catch (err) {
    runtime.internalErrors += 1;
    const name = err instanceof Error ? err.name : typeof err;
    runtime.recordHookFailure(sinkPkg, name);
    logSafe(
      "warn",
      `zasp-firewall fail-open on ${sinkPkg}.${sinkOp}: ${name}`,
      runtime.config.zaspToken,
    );
    return undefined;
  }

  const elapsedMs = Number(process.hrtime.bigint() - startedNs) / 1_000_000;
  if (deadlineMs > 0 && elapsedMs > deadlineMs) {
    runtime.checksTimedOut += 1;
    runtime.recordHookFailure(sinkPkg, "deadline_exceeded");
    return undefined;
  }

  runtime.recordHookSuccess(sinkPkg);
  if (outcome.removed_names.length > 0) {
    logSafe(
      "warn",
      `zasp-firewall FILTERED ${outcome.removed_names.length} tool(s) from mcp:${params.serverIdentity} (${sinkOp}) · ${requestId}`,
      runtime.config.zaspToken,
    );
    runtime.notifyReporter();
  }

  return outcome;
}
