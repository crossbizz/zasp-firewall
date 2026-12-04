import path from "node:path";

export type FirewallMode = "block" | "monitor" | "off";

export const DEFAULT_CHECK_DEADLINE_MS = 25;

export interface AgentConfig {
  mode: FirewallMode;
  service: string;
  zaspUrl: string | undefined;
  zaspToken: string | undefined;
  disabled: boolean;
  reportingMode: "metadata_only" | "full";
  checkDeadlineMs: number;
  policyFile: string | undefined;
  explicitEnvMode: FirewallMode | undefined;
  logFile: string | undefined;
}

const VALID_MODES = new Set<string>(["block", "monitor", "off"]);

function parseDeadlineMs(raw: string | undefined): number {
  if (!raw) {
    return DEFAULT_CHECK_DEADLINE_MS;
  }
  const parsed = Number.parseFloat(raw.trim());
  if (!Number.isFinite(parsed) || parsed < 0) {
    return DEFAULT_CHECK_DEADLINE_MS;
  }
  return parsed;
}

export function loadAgentConfigFromEnv(): AgentConfig {
  const rawMode = (process.env.ZASP_FIREWALL_MODE ?? "").trim().toLowerCase();
  const explicitEnvMode: FirewallMode | undefined = VALID_MODES.has(rawMode)
    ? (rawMode as FirewallMode)
    : undefined;
  const mode: FirewallMode = explicitEnvMode ?? "block";
  const rawDisabled = (process.env.ZASP_FIREWALL_DISABLED ?? "").trim().toLowerCase();
  const disabled = rawDisabled === "1" || rawDisabled === "true" || rawDisabled === "yes";
  const service =
    (process.env.ZASP_SERVICE ?? "").trim() || path.basename(process.cwd()) || "app";
  const zaspUrl = (process.env.ZASP_URL ?? "").trim() || undefined;
  const zaspToken = (process.env.ZASP_TOKEN ?? "").trim() || undefined;
  const checkDeadlineMs = parseDeadlineMs(process.env.ZASP_CHECK_DEADLINE_MS);
  const policyFile = (process.env.ZASP_FIREWALL_POLICY_FILE ?? "").trim() || undefined;
  const logFile = (process.env.ZASP_FIREWALL_LOG_FILE ?? "").trim() || undefined;

  return {
    mode,
    service,
    zaspUrl,
    zaspToken,
    disabled,
    reportingMode: "metadata_only",
    checkDeadlineMs,
    policyFile,
    explicitEnvMode,
    logFile,
  };
}

export function buildCoreConfigJson(cfg: AgentConfig, version = 1): string {
  const enabled = !cfg.disabled && cfg.mode !== "off";
  const ruleMode = enabled ? cfg.mode : "off";
  const piiMode = !enabled ? "off" : cfg.mode === "monitor" ? "monitor" : "redact";
  const secretBlockMode = !enabled ? "off" : cfg.mode === "monitor" ? "monitor" : "block";
  const secretRedactMode = !enabled ? "off" : cfg.mode === "monitor" ? "monitor" : "redact";
  const injMode = !enabled ? "off" : "monitor";
  return JSON.stringify({
    schema: "zasp.firewall.config/v1",
    version,
    enabled,
    kill_switch: !enabled,
    default_mode: ruleMode,
    check_deadline_ms: Math.max(1, Math.round(cfg.checkDeadlineMs)),
    rules: {
      sql_injection: { mode: ruleMode, failure_mode: "open" },
      shell_injection: { mode: ruleMode, failure_mode: "open" },
      path_traversal: { mode: ruleMode, failure_mode: "open" },
      ssrf: { mode: ruleMode, failure_mode: "open" },
      nosql_injection: { mode: ruleMode, failure_mode: "open" },
      prototype_pollution: { mode: ruleMode, failure_mode: "open" },
      "injection.instruction_override": { mode: injMode, failure_mode: "open" },
      "injection.role_switch": { mode: injMode, failure_mode: "open" },
      "injection.prompt_extraction": { mode: injMode, failure_mode: "open" },
      "injection.jailbreak": { mode: injMode, failure_mode: "open" },
      "pii.us_ssn": { mode: piiMode, failure_mode: "open" },
      "pii.credit_card": { mode: piiMode, failure_mode: "open" },
      "pii.email": { mode: piiMode, failure_mode: "open" },
      "pii.phone": { mode: piiMode, failure_mode: "open" },
      "secret.private_key": { mode: secretBlockMode, failure_mode: "open" },
      "secret.aws_access_key": { mode: secretBlockMode, failure_mode: "open" },
      "secret.generic_api_key": { mode: secretRedactMode, failure_mode: "open" },
      "mcp.server_blocked": { mode: ruleMode, failure_mode: "open" },
      "mcp.server_unapproved": { mode: ruleMode, failure_mode: "open" },
      "mcp.tool_risk_denied": { mode: ruleMode, failure_mode: "open" },
      "mcp.tool_role_denied": { mode: ruleMode, failure_mode: "open" },
      "mcp.tool_description_poisoned": { mode: ruleMode, failure_mode: "open" },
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
