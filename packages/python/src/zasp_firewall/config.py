"""Environment configuration and safe logging for the Python firewall agent."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

VALID_MODES = {"block", "monitor", "off"}

logger = logging.getLogger("zasp_firewall")


@dataclass(frozen=True)
class AgentConfig:
    """Resolved agent configuration loaded from environment variables."""

    mode: str = "block"
    service: str = "app"
    zasp_url: str | None = None
    zasp_token: str | None = None
    disabled: bool = False
    reporting_mode: str = "metadata_only"

    @classmethod
    def from_env(cls) -> AgentConfig:
        raw_mode = os.environ.get("ZASP_FIREWALL_MODE", "block").strip().lower()
        mode = raw_mode if raw_mode in VALID_MODES else "block"
        disabled = os.environ.get("ZASP_FIREWALL_DISABLED", "").strip() in {
            "1",
            "true",
            "yes",
        }
        service = os.environ.get("ZASP_SERVICE", "").strip() or Path.cwd().name or "app"
        zasp_url = os.environ.get("ZASP_URL", "").strip() or None
        zasp_token = os.environ.get("ZASP_TOKEN", "").strip() or None
        return cls(
            mode=mode,
            service=service,
            zasp_url=zasp_url,
            zasp_token=zasp_token,
            disabled=disabled,
            reporting_mode="metadata_only",
        )

    def to_core_config_json(self, version: int = 1) -> str:
        enabled = (not self.disabled) and self.mode != "off"
        sql_mode = self.mode if enabled else "off"
        payload = {
            "schema": "zasp.firewall.config/v1",
            "version": version,
            "enabled": enabled,
            "default_mode": sql_mode,
            "rules": {
                "sql_injection": {"mode": sql_mode, "failure_mode": "open"},
                "shell_injection": {"mode": sql_mode, "failure_mode": "open"},
                "path_traversal": {"mode": sql_mode, "failure_mode": "open"},
                "ssrf": {"mode": sql_mode, "failure_mode": "open"},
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
