import path from "node:path";

export type FirewallMode = "block" | "monitor" | "off";

export interface AgentConfig {
  mode: FirewallMode;
  service: string;
  zaspUrl: string | undefined;
  zaspToken: string | undefined;
  disabled: boolean;
  reportingMode: "metadata_only" | "full";
}

const VALID_MODES = new Set<string>(["block", "monitor", "off"]);

export function loadAgentConfigFromEnv(): AgentConfig {
  const rawMode = (process.env.ZASP_FIREWALL_MODE ?? "block").trim().toLowerCase();
  const mode: FirewallMode = VALID_MODES.has(rawMode)
    ? (rawMode as FirewallMode)
    : "block";
  const rawDisabled = (process.env.ZASP_FIREWALL_DISABLED ?? "").trim().toLowerCase();
  const disabled = rawDisabled === "1" || rawDisabled === "true" || rawDisabled === "yes";
  const service =
    (process.env.ZASP_SERVICE ?? "").trim() || path.basename(process.cwd()) || "app";
  const zaspUrl = (process.env.ZASP_URL ?? "").trim() || undefined;
  const zaspToken = (process.env.ZASP_TOKEN ?? "").trim() || undefined;

  return {
    mode,
    service,
    zaspUrl,
    zaspToken,
    disabled,
    reportingMode: "metadata_only",
  };
}

export function buildCoreConfigJson(cfg: AgentConfig, version = 1): string {
  const enabled = !cfg.disabled && cfg.mode !== "off";
  const ruleMode = enabled ? cfg.mode : "off";
  return JSON.stringify({
    schema: "zasp.firewall.config/v1",
    version,
    enabled,
    default_mode: ruleMode,
    rules: {
      sql_injection: { mode: ruleMode, failure_mode: "open" },
      shell_injection: { mode: ruleMode, failure_mode: "open" },
      path_traversal: { mode: ruleMode, failure_mode: "open" },
      ssrf: { mode: ruleMode, failure_mode: "open" },
    },
    reporting: { mode: cfg.reportingMode, heartbeat_seconds: 60 },
  });
}

export function sanitizeLogMessage(message: string, token?: string): string {
  const active = token ?? process.env.ZASP_TOKEN;
  if (!active) {
    return message;
  }
  return message.split(active).join("[REDACTED_TOKEN]");
}

export function logSafe(
  level: "info" | "warn" | "error",
  message: string,
  token?: string,
): void {
  const clean = sanitizeLogMessage(message, token);
  if (level === "error") {
    console.error(clean);
  } else if (level === "warn") {
    console.warn(clean);
  } else {
    console.info(clean);
  }
}
