import path from "node:path";
import type { BlockHandler } from "./runtime.js";

export const DEFAULT_BLOCK_ERROR = "request_blocked";
export const DEFAULT_RATE_LIMIT_ERROR = "rate_limited";
export const AGENT_ID_HEADER = "X-Zasp-Agent-Id";

const ACTION_LABELS: Record<string, string> = {
  block: "BLOCKED",
  monitor: "MONITORED",
  redact: "REDACTED",
};

export interface StartupLineParams {
  version: string;
  mode: string;
  hooks: readonly string[];
  zaspUrl?: string;
  zaspToken?: string;
  unsupported?: readonly string[];
  bypassed?: readonly string[];
}

export interface DetectionLineParams {
  action: string;
  ruleId: string;
  method?: string;
  route?: string;
  inputSource?: string;
  callsite?: string;
  requestId?: string;
  agentId?: string;
}

export interface ResolvedBlockedResponse {
  status: number;
  body: Record<string, unknown>;
  headers: Record<string, string>;
}

export function formatZaspDestination(zaspUrl?: string, zaspToken?: string): string {
  if (!zaspUrl || !zaspToken) {
    return "not configured (findings in this log)";
  }
  const raw = zaspUrl.trim();
  const candidate = raw.includes("://") ? raw : `https://${raw}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.host) {
      return parsed.host;
    }
  } catch {
    // Fall back safely without leaking raw URL/token.
  }
  return "configured";
}

export function formatStartupLine(params: StartupLineParams): string {
  const hooksStr = params.hooks.length > 0 ? params.hooks.join(", ") : "none";
  const extras: string[] = [];
  if (params.unsupported && params.unsupported.length > 0) {
    extras.push(`unsupported: ${params.unsupported.join(", ")}`);
  }
  if (params.bypassed && params.bypassed.length > 0) {
    extras.push(`bypassed: ${params.bypassed.join(", ")}`);
  }
  const extraStr = extras.length > 0 ? ` · ${extras.join(" · ")}` : "";
  const dest = formatZaspDestination(params.zaspUrl, params.zaspToken);
  return `zasp-firewall ${params.version} active · mode=${params.mode} · hooks: ${hooksStr}${extraStr} · zasp: ${dest}`;
}

export function formatDetectionLine(params: DetectionLineParams): string {
  const key = params.action.toLowerCase();
  const label = ACTION_LABELS[key] ?? params.action.toUpperCase();
  const parts: string[] = [`zasp-firewall ${label} ${params.ruleId}`];

  const routeDesc = `${(params.method ?? "").trim()} ${(params.route ?? "").trim()}`.trim();
  if (routeDesc) {
    parts.push(routeDesc);
  }
  if (params.inputSource) {
    parts.push(`input ${params.inputSource}`);
  }
  if (params.callsite) {
    parts.push(params.callsite);
  }
  if (params.requestId) {
    parts.push(params.requestId);
  }
  if (params.agentId) {
    parts.push(`agent ${params.agentId}`);
  }
  return parts.join(" · ");
}

const STACK_FRAME_RE = /\(?((?:file:\/\/)?[^()\n]+):(\d+):\d+\)?$/;

export function captureAppCallsite(): string | undefined {
  const stack = new Error().stack;
  if (!stack) {
    return undefined;
  }
  const cwd = process.cwd();
  const lines = stack.split("\n").slice(1);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    const match = STACK_FRAME_RE.exec(trimmed);
    if (!match) {
      continue;
    }
    let filePath = (match[1] ?? "").trim();
    const lineNo = match[2] ?? "";
    if (!filePath || !lineNo) {
      continue;
    }
    if (filePath.startsWith("file://")) {
      try {
        filePath = new URL(filePath).pathname;
      } catch {
        continue;
      }
    }
    const norm = filePath.replace(/\\/g, "/");
    const isInternal =
      norm.startsWith("node:") ||
      norm.includes("/packages/node/dist/") ||
      norm.includes("/packages/node/src/") ||
      norm.includes("/node_modules/@zasp/firewall/") ||
      norm.includes("/node_modules/");
    if (isInternal) {
      continue;
    }
    const rel = path.relative(cwd, filePath).replace(/\\/g, "/");
    const display = rel && !rel.startsWith("..") ? rel : path.basename(filePath);
    return `${display}:${lineNo}`;
  }
  return undefined;
}

export function resolveBlockedResponse(
  requestId: string,
  route: string,
  method: string,
  handler: BlockHandler | undefined,
  defaultStatus = 403,
  retryAfter?: number,
): ResolvedBlockedResponse {
  const defaultErr = defaultStatus === 429 ? DEFAULT_RATE_LIMIT_ERROR : DEFAULT_BLOCK_ERROR;
  const baseHeaders: Record<string, string> = {};
  if (typeof retryAfter === "number" && Number.isFinite(retryAfter)) {
    baseHeaders["Retry-After"] = String(Math.max(1, Math.trunc(retryAfter)));
  }
  const fallback: ResolvedBlockedResponse = {
    status: defaultStatus,
    body: { error: defaultErr, request_id: requestId },
    headers: baseHeaders,
  };
  if (!handler) {
    return fallback;
  }

  try {
    const result = handler({ requestId, route, method });
    if (result && typeof result === "object" && !Array.isArray(result)) {
      const obj = result as Record<string, unknown>;
      const hasStructuredShape =
        "body" in obj && ("status" in obj || "headers" in obj);
      if (hasStructuredShape) {
        const status =
          typeof obj.status === "number" && Number.isFinite(obj.status)
            ? Math.trunc(obj.status)
            : defaultStatus;
        const body =
          obj.body && typeof obj.body === "object" && !Array.isArray(obj.body)
            ? ({ ...(obj.body as Record<string, unknown>) })
            : fallback.body;
        const headers: Record<string, string> = { ...baseHeaders };
        if (obj.headers && typeof obj.headers === "object" && !Array.isArray(obj.headers)) {
          for (const [k, v] of Object.entries(obj.headers as Record<string, unknown>)) {
            headers[String(k)] = String(v);
          }
        }
        return { status, body, headers };
      }
      return {
        status: defaultStatus,
        body: { ...obj },
        headers: { ...baseHeaders },
      };
    }
  } catch {
    return fallback;
  }
  return fallback;
}
