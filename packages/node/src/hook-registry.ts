import type { HookCircuitBreaker } from "./circuit-breaker.js";
import { logSafe } from "./config.js";

export type HookState =
  | "active"
  | "disabled_errors"
  | "unsupported_version"
  | "disabled_config"
  | "bypassed";

export interface HookStatus {
  package: string;
  version: string;
  state: HookState;
  supportedRange?: string;
  reason?: string;
}

export function recordHookStatusEntry(
  hookStatuses: Map<string, HookStatus>,
  activeHooks: string[],
  pkg: string,
  version: string,
  state: HookState,
  supportedRange?: string,
  reason?: string,
): void {
  const status: HookStatus = { package: pkg, version, state };
  if (supportedRange !== undefined) {
    status.supportedRange = supportedRange;
  }
  if (reason !== undefined) {
    status.reason = reason;
  }
  hookStatuses.set(pkg, status);
  if (state === "active" && !activeHooks.includes(pkg)) {
    activeHooks.push(pkg);
  }
}

export function snapshotHookStatuses(
  hookStatuses: Map<string, HookStatus>,
  circuitBreaker: HookCircuitBreaker,
): HookStatus[] {
  const out: HookStatus[] = [];
  for (const status of hookStatuses.values()) {
    const copy: HookStatus = { ...status };
    if (circuitBreaker.isOpen(copy.package)) {
      copy.state = "disabled_errors";
    } else if (copy.state === "disabled_errors") {
      copy.state = "active";
    }
    out.push(copy);
  }
  return out.sort((a, b) => a.package.localeCompare(b.package));
}

export function recordHookFailureEntry(
  hookStatuses: Map<string, HookStatus>,
  circuitBreaker: HookCircuitBreaker,
  pkg: string,
  reason: string,
  zaspToken?: string,
): boolean {
  const tripped = circuitBreaker.recordFailure(pkg);
  if (tripped) {
    const existing = hookStatuses.get(pkg);
    hookStatuses.set(pkg, {
      package: pkg,
      version: existing?.version ?? "unknown",
      state: "disabled_errors",
      reason,
    });
    logSafe(
      "warn",
      `zasp-firewall circuit breaker opened for hook '${pkg}' (${reason}); hook disabled, remaining hooks active`,
      zaspToken,
    );
  }
  return tripped;
}

export function resetHookBreakerStatuses(
  hookStatuses: Map<string, HookStatus>,
  circuitBreaker: HookCircuitBreaker,
  pkg?: string,
): void {
  circuitBreaker.reset(pkg);
  const keys = pkg !== undefined ? [pkg] : Array.from(hookStatuses.keys());
  for (const k of keys) {
    const existing = hookStatuses.get(k);
    if (existing && existing.state === "disabled_errors") {
      existing.state = "active";
      delete existing.reason;
    }
  }
}
