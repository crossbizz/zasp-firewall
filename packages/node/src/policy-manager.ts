import fs from "node:fs";
import type { AgentConfig, FirewallMode } from "./config.js";
import { runBypassingHooks } from "./context.js";
import { resolvePolicyFilePath } from "./policy-watcher.js";

export interface DerivedConfigState {
  killSwitchActive: boolean;
  effectiveMode: FirewallMode;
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

  const out: DerivedConfigState = {
    killSwitchActive,
    effectiveMode,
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
