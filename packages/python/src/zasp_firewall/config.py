"""Environment configuration and safe logging for the Python firewall agent."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

VALID_MODES = {"block", "monitor", "off"}
DEFAULT_CHECK_DEADLINE_MS = 25.0
DEFAULT_REMOTE_POLICY_INTERVAL_S = 30.0

logger = logging.getLogger("zasp_firewall")


def _parse_bool_env(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes"}


def _parse_remote_interval_s(raw_ms: str, raw_s: str) -> float:
    for text, scale in ((raw_ms.strip(), 0.001), (raw_s.strip(), 1.0)):
        if not text:
            continue
        try:
            val = float(text) * scale
        except ValueError:
            continue
        if val >= 0.02:
            return val
    return DEFAULT_REMOTE_POLICY_INTERVAL_S


def _parse_deadline_ms(raw: str) -> float:
    text = raw.strip()
    if not text:
        return DEFAULT_CHECK_DEADLINE_MS
    try:
        val = float(text)
    except ValueError:
        return DEFAULT_CHECK_DEADLINE_MS
    if val < 0:
        return DEFAULT_CHECK_DEADLINE_MS
    return val


@dataclass(frozen=True)
class AgentConfig:
    """Resolved agent configuration loaded from environment variables."""

    mode: str = "block"
    service: str = "app"
    zasp_url: str | None = None
    zasp_token: str | None = None
    disabled: bool = False
    reporting_mode: str = "metadata_only"
    check_deadline_ms: float = DEFAULT_CHECK_DEADLINE_MS
    policy_file: str | None = None
    explicit_env_mode: str | None = None
    log_file: str | None = None
    remote_policy_enabled: bool = False
    remote_policy_interval_s: float = DEFAULT_REMOTE_POLICY_INTERVAL_S

    @classmethod
    def from_env(cls) -> AgentConfig:
        env_mode_raw = os.environ.get("ZASP_FIREWALL_MODE", "").strip().lower()
        explicit_env_mode = env_mode_raw if env_mode_raw in VALID_MODES else None
        mode = explicit_env_mode or "block"
        disabled = _parse_bool_env(os.environ.get("ZASP_FIREWALL_DISABLED", ""))
        service = os.environ.get("ZASP_SERVICE", "").strip() or Path.cwd().name or "app"
        zasp_url = os.environ.get("ZASP_URL", "").strip() or None
        zasp_token = os.environ.get("ZASP_TOKEN", "").strip() or None
        check_deadline_ms = _parse_deadline_ms(os.environ.get("ZASP_CHECK_DEADLINE_MS", ""))
        policy_file = os.environ.get("ZASP_FIREWALL_POLICY_FILE", "").strip() or None
        log_file = os.environ.get("ZASP_FIREWALL_LOG_FILE", "").strip() or None
        remote_policy_enabled = _parse_bool_env(os.environ.get("ZASP_FIREWALL_REMOTE_POLICY", ""))
        remote_policy_interval_s = _parse_remote_interval_s(
            os.environ.get("ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS", ""),
            os.environ.get("ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_SECS", ""),
        )
        return cls(
            mode=mode,
            service=service,
            zasp_url=zasp_url,
            zasp_token=zasp_token,
            disabled=disabled,
            reporting_mode="metadata_only",
            check_deadline_ms=check_deadline_ms,
            policy_file=policy_file,
            explicit_env_mode=explicit_env_mode,
            log_file=log_file,
            remote_policy_enabled=remote_policy_enabled,
            remote_policy_interval_s=remote_policy_interval_s,
        )

    def to_core_config_json(self, version: int = 1) -> str:
        enabled = (not self.disabled) and self.mode != "off"
        rule_mode = self.mode if enabled else "off"
        if not enabled:
            pii_mode = secret_block_mode = secret_redact_mode = inj_mode = "off"
        elif self.mode == "monitor":
            pii_mode = secret_block_mode = secret_redact_mode = inj_mode = "monitor"
        else:
            pii_mode = "redact"
            secret_block_mode = "block"
            secret_redact_mode = "redact"
            inj_mode = "monitor"
        payload = {
            "schema": "zasp.firewall.config/v1",
            "version": version,
            "enabled": enabled,
            "kill_switch": not enabled,
            "default_mode": rule_mode,
            "check_deadline_ms": max(1, int(round(self.check_deadline_ms))),
            "rules": {
                "sql_injection": {"mode": rule_mode, "failure_mode": "open"},
                "shell_injection": {"mode": rule_mode, "failure_mode": "open"},
                "path_traversal": {"mode": rule_mode, "failure_mode": "open"},
                "ssrf": {"mode": rule_mode, "failure_mode": "open"},
                "nosql_injection": {"mode": rule_mode, "failure_mode": "open"},
                "prototype_pollution": {"mode": rule_mode, "failure_mode": "open"},
                "injection.instruction_override": {"mode": inj_mode, "failure_mode": "open"},
                "injection.role_switch": {"mode": inj_mode, "failure_mode": "open"},
                "injection.prompt_extraction": {"mode": inj_mode, "failure_mode": "open"},
                "injection.jailbreak": {"mode": inj_mode, "failure_mode": "open"},
                "pii.us_ssn": {"mode": pii_mode, "failure_mode": "open"},
                "pii.credit_card": {"mode": pii_mode, "failure_mode": "open"},
                "pii.email": {"mode": pii_mode, "failure_mode": "open"},
                "pii.phone": {"mode": pii_mode, "failure_mode": "open"},
                "secret.private_key": {"mode": secret_block_mode, "failure_mode": "open"},
                "secret.aws_access_key": {"mode": secret_block_mode, "failure_mode": "open"},
                "secret.generic_api_key": {"mode": secret_redact_mode, "failure_mode": "open"},
                "mcp.server_blocked": {"mode": rule_mode, "failure_mode": "open"},
                "mcp.server_unapproved": {"mode": rule_mode, "failure_mode": "open"},
                "mcp.tool_risk_denied": {"mode": rule_mode, "failure_mode": "open"},
                "mcp.tool_role_denied": {"mode": rule_mode, "failure_mode": "open"},
                "mcp.tool_description_poisoned": {"mode": rule_mode, "failure_mode": "open"},
            },
            "reporting": {"mode": self.reporting_mode, "heartbeat_seconds": 60},
        }
        return json.dumps(payload)


def sanitize_log_message(message: str, token: str | None = None) -> str:
    """Ensure ZASP_TOKEN never appears in any logged message."""
    if not token:
        return message
    return message.replace(token, "[REDACTED_TOKEN]")


def log_safe(level: int, message: str, *, token: str | None = None) -> None:
    """Emit a log message guaranteed never to contain the configured ZASP_TOKEN."""
    active_token = token or os.environ.get("ZASP_TOKEN")
    logger.log(level, sanitize_log_message(message, active_token))
