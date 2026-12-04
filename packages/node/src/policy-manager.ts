import fs from "node:fs";
import type { AgentConfig, FirewallMode } from "./config.js";
import { runBypassingHooks } from "./context.js";
import { PolicyWatcher, resolvePolicyFilePath, sha256Text } from "./policy-watcher.js";
import { RemotePolicyPoller } from "./remote-policy.js";
import type { FirewallRuntime } from "./runtime.js";

export interface DerivedConfigState {
  killSwitchActive: boolean;
  effectiveMode: FirewallMode;
  hasIngressRules: boolean;
  checkDeadlineMs?: number;
  heartbeatSeconds?: number;
  reportingFilePath?: string;
}

export function deriveStateFromConfigObject(
  parsed: Record<string, unknown>,
  config: AgentConfig,
): DerivedConfigState {
  const enabled = parsed.enabled !== false;
  const killSwitch = parsed.kill_switch === true;
  const defaultMode = String(parsed.default_mode ?? "block").toLowerCase();
  const rules = parsed.rules;
  let anyRuleActive = false;
  if (rules && typeof rules === "object" && !Array.isArray(rules)) {
    for (const val of Object.values(rules as Record<string, unknown>)) {
      if (
        val &&
        typeof val === "object" &&
        String((val as { mode?: unknown }).mode ?? "").toLowerCase() !== "off"
      ) {
        anyRuleActive = true;
        break;
      }
    }
  }
  const allRulesOff = defaultMode === "off" && !anyRuleActive;
  const killSwitchActive = config.disabled || !enabled || killSwitch || allRulesOff;
  let effectiveMode: FirewallMode = "block";
  if (killSwitchActive) {
    effectiveMode = "off";
  } else if (defaultMode === "monitor" || defaultMode === "block" || defaultMode === "off") {
    effectiveMode = defaultMode;
  }

  let hasIngressRules = false;
  if (!killSwitchActive) {
    const ing = parsed.ingress;
    if (ing && typeof ing === "object" && !Array.isArray(ing)) {
      const obj = ing as Record<string, unknown>;
      hasIngressRules =
        (Array.isArray(obj.blocked_users) && obj.blocked_users.length > 0) ||
        (Array.isArray(obj.blocked_ips) && obj.blocked_ips.length > 0) ||
        (Array.isArray(obj.blocked_bots) && obj.blocked_bots.length > 0) ||
        obj.block_known_scanners === true;
    }
    const blk = parsed.blocked;
    if (!hasIngressRules && blk && typeof blk === "object" && !Array.isArray(blk)) {
      const obj = blk as Record<string, unknown>;
      hasIngressRules =
        (Array.isArray(obj.user_ids) && obj.user_ids.length > 0) ||
        (Array.isArray(obj.ip_cidrs) && obj.ip_cidrs.length > 0) ||
        (Array.isArray(obj.bots) && obj.bots.length > 0);
    }
    if (!hasIngressRules && Array.isArray(parsed.rate_limits) && parsed.rate_limits.length > 0) {
      hasIngressRules = true;
    }
    const aw = parsed.attack_wave;
    if (!hasIngressRules && aw && typeof aw === "object" && !Array.isArray(aw)) {
      const awObj = aw as Record<string, unknown>;
      if (awObj.enabled !== false) {
        const awMode = String(awObj.mode ?? "monitor").toLowerCase();
        if (awMode === "block") {
          hasIngressRules = true;
        }
      }
    }
    if (!hasIngressRules && rules && typeof rules === "object" && !Array.isArray(rules)) {
      const awRule = (rules as Record<string, unknown>)["ingress.attack_wave"];
      if (
        awRule &&
        typeof awRule === "object" &&
        String((awRule as { mode?: unknown }).mode ?? "").toLowerCase() === "block"
      ) {
        hasIngressRules = true;
      }
    }
  }

  const out: DerivedConfigState = {
    killSwitchActive,
    effectiveMode,
    hasIngressRules,
  };
  if (typeof parsed.check_deadline_ms === "number" && Number.isFinite(parsed.check_deadline_ms)) {
    out.checkDeadlineMs = Math.max(0, parsed.check_deadline_ms);
  }
  const reporting = parsed.reporting;
  if (reporting && typeof reporting === "object" && !Array.isArray(reporting)) {
    const rep = reporting as Record<string, unknown>;
    if (typeof rep.heartbeat_seconds === "number" && rep.heartbeat_seconds >= 5) {
      out.heartbeatSeconds = Math.round(rep.heartbeat_seconds);
    }
    out.reportingFilePath =
      typeof rep.file_path === "string" && rep.file_path.trim().length > 0
        ? rep.file_path.trim()
        : config.logFile;
  }
  return out;
}

export function readInitialPolicyFile(
  config: AgentConfig,
): { path: string; content?: string; error?: string } | undefined {
  const policyPath = resolvePolicyFilePath(config);
  if (!policyPath) {
    return undefined;
  }
  return runBypassingHooks(() => {
    if (!fs.existsSync(policyPath)) {
      return undefined;
    }
    try {
      return { path: policyPath, content: fs.readFileSync(policyPath, "utf8") };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        path: policyPath,
        error: `unable to read policy file '${policyPath}': ${msg}`,
      };
    }
  });
}

export function createPolicyWatcherForRuntime(
  runtime: FirewallRuntime,
  current: PolicyWatcher | undefined,
): PolicyWatcher | undefined {
  const policyPath = resolvePolicyFilePath(runtime.config);
  if (!policyPath) {
    return current;
  }
  if (current && current.filePath === policyPath) {
    current.start();
    return current;
  }
  current?.stop();
  const watcher = new PolicyWatcher(runtime, policyPath);
  runBypassingHooks(() => {
    try {
      if (fs.existsSync(policyPath)) {
        watcher.seedHash(sha256Text(fs.readFileSync(policyPath, "utf8")));
      }
    } catch {
      // Watcher will retry on next poll.
    }
  });
  watcher.start();
  return watcher;
}

export function createRemotePollerForRuntime(
  runtime: FirewallRuntime,
  current: RemotePolicyPoller | undefined,
): RemotePolicyPoller | undefined {
  const cfg = runtime.config;
  if (cfg.disabled || !cfg.remotePolicyEnabled || !cfg.zaspUrl || !cfg.zaspToken) {
    return current;
  }
  if (current) {
    current.start();
    return current;
  }
  const poller = new RemotePolicyPoller(runtime, {
    baseUrl: cfg.zaspUrl,
    token: cfg.zaspToken,
    intervalMs: cfg.remotePolicyIntervalMs,
  });
  poller.start();
  return poller;
}
