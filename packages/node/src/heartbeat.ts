import os from "node:os";
import type { FirewallRuntime } from "./runtime.js";
import { coreVersion } from "./wasm.js";

const AGENT_VERSION = "0.1.0";
const MAX_LATENCY_SAMPLES_PER_SINK = 256;

export interface SinkLatencyPercentiles {
  p50: number;
  p99: number;
  max: number;
}

export interface SinkStatsEntry {
  kind: string;
  calls: number;
  checked: number;
  detected: number;
  blocked: number;
  check_latency_us: SinkLatencyPercentiles;
}

export interface HeartbeatPayload {
  schema: "zasp.firewall.heartbeat/v1";
  instance_id: string;
  service: string;
  agent: {
    language: "node";
    version: string;
    core_version: string;
  };
  runtime: {
    name: string;
    version: string;
    os: string;
    arch: string;
  };
  host: {
    hostname: string | null;
    container_id: string | null;
    k8s_pod: string | null;
    k8s_namespace: string | null;
  };
  config_etag: string | null;
  mode: "block" | "monitor" | "off";
  uptime_seconds: number;
  policy: {
    source: string;
    hash: string | null;
    reload_count: number;
    error_count: number;
    last_error: string | null;
    rules: Record<string, string>;
  };
  hooks: Array<{
    package: string;
    version: string;
    state: string;
    supported_range?: string;
    reason?: string;
  }>;
  window: {
    from: string;
    to: string;
  };
  stats: {
    requests: number;
    sinks: SinkStatsEntry[];
    events_dropped: number;
    internal_errors: number;
    checks_timed_out: number;
  };
}

interface MutableSinkBucket {
  calls: number;
  checked: number;
  detected: number;
  blocked: number;
  latencies: number[];
  latencyCursor: number;
}

function percentile(sorted: number[], pct: number): number {
  if (sorted.length === 0) {
    return 0;
  }
  const idx = Math.max(
    0,
    Math.min(sorted.length - 1, Math.round((pct / 100) * (sorted.length - 1))),
  );
  return Math.round((sorted[idx] ?? 0) * 100) / 100;
}

export class SinkStatsTracker {
  private readonly startedAtMs: number = Date.now();
  private windowStartMs: number = this.startedAtMs;
  private requests = 0;
  private readonly sinks = new Map<string, MutableSinkBucket>();

  public recordRequest(): void {
    this.requests += 1;
  }

  public recordSinkCheck(params: {
    sinkKind: string;
    checked?: boolean;
    detected?: boolean;
    blocked?: boolean;
    latencyUs?: number;
  }): void {
    const rawKind = params.sinkKind;
    const kind =
      rawKind === "sql" ||
      rawKind === "shell" ||
      rawKind === "path" ||
      rawKind === "ssrf" ||
      rawKind === "llm" ||
      rawKind === "mcp"
        ? rawKind
        : (rawKind || "unknown").trim().toLowerCase();
    let bucket = this.sinks.get(kind);
    if (!bucket) {
      bucket = {
        calls: 0,
        checked: 0,
        detected: 0,
        blocked: 0,
        latencies: [],
        latencyCursor: 0,
      };
      this.sinks.set(kind, bucket);
    }
    bucket.calls += 1;
    if (params.checked !== false) {
      bucket.checked += 1;
    }
    if (params.detected) {
      bucket.detected += 1;
    }
    if (params.blocked) {
      bucket.blocked += 1;
    }
    if (typeof params.latencyUs === "number" && params.latencyUs >= 0) {
      if (bucket.latencies.length < MAX_LATENCY_SAMPLES_PER_SINK) {
        bucket.latencies.push(params.latencyUs);
      } else {
        bucket.latencies[bucket.latencyCursor] = params.latencyUs;
        bucket.latencyCursor = (bucket.latencyCursor + 1) % MAX_LATENCY_SAMPLES_PER_SINK;
      }
    }
  }

  public snapshotAndAdvanceWindow(): {
    windowFrom: string;
    windowTo: string;
    requests: number;
    sinks: SinkStatsEntry[];
    uptimeSeconds: number;
  } {
    const nowMs = Date.now();
    const windowFrom = new Date(this.windowStartMs).toISOString();
    const windowTo = new Date(nowMs).toISOString();
    this.windowStartMs = nowMs;

    const sinksOut: SinkStatsEntry[] = [];
    for (const kind of Array.from(this.sinks.keys()).sort()) {
      const b = this.sinks.get(kind);
      if (!b) continue;
      const sorted = [...b.latencies].sort((a, c) => a - c);
      sinksOut.push({
        kind,
        calls: b.calls,
        checked: b.checked,
        detected: b.detected,
        blocked: b.blocked,
        check_latency_us: {
          p50: percentile(sorted, 50),
          p99: percentile(sorted, 99),
          max:
            sorted.length > 0
              ? Math.round((sorted[sorted.length - 1] ?? 0) * 100) / 100
              : 0,
        },
      });
    }

    return {
      windowFrom,
      windowTo,
      requests: this.requests,
      sinks: sinksOut,
      uptimeSeconds: Math.round(Math.max(0, (nowMs - this.startedAtMs) / 1000) * 1000) / 1000,
    };
  }
}

function safeCoreVersion(): string {
  try {
    return coreVersion();
  } catch {
    return AGENT_VERSION;
  }
}

function effectiveRulesSummary(runtime: FirewallRuntime): Record<string, string> {
  const eng = runtime.engine;
  if (!eng) {
    return {};
  }
  try {
    const parsed = JSON.parse(eng.configJson()) as { rules?: Record<string, { mode?: unknown }> };
    if (!parsed.rules || typeof parsed.rules !== "object") {
      return {};
    }
    const out: Record<string, string> = {};
    for (const key of Object.keys(parsed.rules).sort()) {
      const mode = parsed.rules[key]?.mode;
      if (typeof mode === "string") {
        out[key] = mode;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function buildHeartbeatPayload(runtime: FirewallRuntime): HeartbeatPayload {
  const snap = runtime.stats.snapshotAndAdvanceWindow();
  const rawMode = runtime.isKillSwitched() ? "off" : runtime.effectiveMode;
  const mode: "block" | "monitor" | "off" =
    rawMode === "monitor" || rawMode === "off" ? rawMode : "block";

  const hooks = runtime.getHookStatuses().map((h) => {
    const entry: {
      package: string;
      version: string;
      state: string;
      supported_range?: string;
      reason?: string;
    } = {
      package: h.package,
      version: h.version,
      state: h.state,
    };
    if (h.supportedRange) {
      entry.supported_range = h.supportedRange;
    }
    if (h.reason) {
      entry.reason = h.reason;
    }
    return entry;
  });

  let hostname: string | null = null;
  try {
    hostname = os.hostname() || null;
  } catch {
    hostname = null;
  }

  return {
    schema: "zasp.firewall.heartbeat/v1",
    instance_id: runtime.instanceId,
    service: runtime.config.service,
    agent: {
      language: "node",
      version: AGENT_VERSION,
      core_version: safeCoreVersion(),
    },
    runtime: {
      name: "node",
      version: process.versions.node,
      os: process.platform,
      arch: process.arch,
    },
    host: {
      hostname,
      container_id: process.env.CONTAINER_ID || null,
      k8s_pod: process.env.POD_NAME || process.env.K8S_POD_NAME || null,
      k8s_namespace: process.env.POD_NAMESPACE || process.env.K8S_NAMESPACE || null,
    },
    config_etag: runtime.configEtag ?? (runtime.policyHash ? runtime.policyHash.slice(0, 16) : null),
    mode,
    uptime_seconds: snap.uptimeSeconds,
    policy: {
      source: runtime.policySource,
      hash: runtime.policyHash || null,
      reload_count: runtime.policyReloadCount,
      error_count: runtime.policyErrorCount,
      last_error: runtime.policyLastError ?? null,
      rules: effectiveRulesSummary(runtime),
    },
    hooks,
    window: {
      from: snap.windowFrom,
      to: snap.windowTo,
    },
    stats: {
      requests: snap.requests,
      sinks: snap.sinks,
      events_dropped: runtime.totalDroppedEvents(),
      internal_errors: runtime.internalErrors,
      checks_timed_out: runtime.checksTimedOut,
    },
  };
}
