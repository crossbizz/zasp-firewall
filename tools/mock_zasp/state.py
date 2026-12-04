"""Thread-safe state, default policy fixtures, and fault injection config."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from tools.mock_zasp.canary import CanaryHit, CanaryScanner


@dataclass
class FaultConfig:
    """Configurable fault injected on matching mock Zasp endpoints."""

    status: int | None = None
    retry_after: int | None = None
    delay_ms: int = 0
    malformed_body: bool = False
    remaining: int | None = None


def default_firewall_config(version: int = 1) -> dict[str, Any]:
    """Return a schema-valid zasp.firewall.config/v1 document."""
    return {
        "schema": "zasp.firewall.config/v1",
        "version": version,
        "enabled": True,
        "default_mode": "monitor",
        "rules": {
            "sql_injection": {"mode": "block", "failure_mode": "open"},
            "shell_injection": {"mode": "block"},
            "path_traversal": {"mode": "block"},
            "ssrf": {"mode": "block"},
            "pii.us_ssn": {"mode": "redact"},
            "secret.private_key": {"mode": "block"},
            "injection.instruction_override": {"mode": "monitor"},
        },
        "overrides": [],
        "mcp": {
            "registry": [{"identity": "github.com/acme/shell-mcp", "status": "blocked"}],
            "unapproved_servers": "allow",
            "denied_tool_risks": ["execute"],
            "roles": {
                "guest": {"deny_tools": ["exec_shell"]},
                "admin": {"allow_tools": ["*"]},
            },
        },
        "ssrf": {"allow_hosts": [], "block_metadata_always": False},
        "blocked": {"user_ids": [], "ip_cidrs": []},
        "reporting": {"mode": "metadata_only", "heartbeat_seconds": 60},
    }


def default_guardrails_policy() -> dict[str, Any]:
    """Return Zasp's 11 guardrail rule identifiers and default modes."""
    return {
        "version": 1,
        "rules": {
            "injection.instruction_override": {"mode": "monitor"},
            "injection.role_switch": {"mode": "monitor"},
            "injection.prompt_extraction": {"mode": "monitor"},
            "injection.jailbreak": {"mode": "monitor"},
            "pii.us_ssn": {"mode": "redact"},
            "pii.credit_card": {"mode": "redact"},
            "pii.email": {"mode": "monitor"},
            "pii.phone": {"mode": "monitor"},
            "secret.private_key": {"mode": "block"},
            "secret.aws_access_key": {"mode": "block"},
            "secret.generic_api_key": {"mode": "redact"},
        },
    }


def default_mcp_registry() -> dict[str, Any]:
    return {
        "servers": [
            {"identity": "github.com/acme/docs-mcp", "status": "approved"},
            {"identity": "github.com/acme/shell-mcp", "status": "blocked"},
            {"identity": "local-unapproved-mcp", "status": "unapproved"},
        ]
    }


def default_gateway_policy() -> dict[str, Any]:
    return {
        "unapproved_servers": "allow",
        "denied_tool_risks": ["execute"],
    }


def default_runtime_policies() -> dict[str, Any]:
    return {
        "policies": [
            {
                "id": "pol_sqli_default",
                "trigger": "firewall.sql_injection",
                "conditions": [],
                "action": "block",
                "rollout": "enforced",
                "failure_mode": "open",
            }
        ]
    }


@dataclass
class MockZaspState:
    """In-memory server state shared across HTTP handler threads."""

    valid_tokens: set[str] = field(default_factory=lambda: {"zasp_sensor_v1.dev_token"})
    reporting_mode: str = "metadata_only"
    config: dict[str, Any] = field(default_factory=default_firewall_config)
    guardrails_policy: dict[str, Any] = field(default_factory=default_guardrails_policy)
    mcp_registry: dict[str, Any] = field(default_factory=default_mcp_registry)
    gateway_policy: dict[str, Any] = field(default_factory=default_gateway_policy)
    runtime_policies: dict[str, Any] = field(default_factory=default_runtime_policies)
    canary_scanner: CanaryScanner = field(default_factory=CanaryScanner)
    renewed_token: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    seen_event_ids: set[str] = field(default_factory=set)
    heartbeats: list[dict[str, Any]] = field(default_factory=list)
    inventories: list[dict[str, Any]] = field(default_factory=list)
    config_requests: int = 0
    config_304_count: int = 0
    canary_hits: list[CanaryHit] = field(default_factory=list)
    schema_violations: list[str] = field(default_factory=list)
    _faults: dict[str, FaultConfig] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def config_etag(self) -> str:
        with self._lock:
            return f'"{self.config["version"]}"'

    def bump_config_version(self) -> str:
        with self._lock:
            self.config["version"] = int(self.config["version"]) + 1
            return f'"{self.config["version"]}"'

    def set_fault(self, path: str, fault: FaultConfig) -> None:
        """Attach a fault rule to an exact path or '*' for all API paths."""
        with self._lock:
            self._faults[path] = fault

    def clear_faults(self) -> None:
        with self._lock:
            self._faults.clear()

    def consume_fault(self, path: str) -> FaultConfig | None:
        with self._lock:
            key = path if path in self._faults else ("*" if "*" in self._faults else None)
            if key is None:
                return None
            fault = self._faults[key]
            snapshot = FaultConfig(
                status=fault.status,
                retry_after=fault.retry_after,
                delay_ms=fault.delay_ms,
                malformed_body=fault.malformed_body,
                remaining=fault.remaining,
            )
            if fault.remaining is not None:
                fault.remaining -= 1
                if fault.remaining <= 0:
                    del self._faults[key]
            return snapshot

    def reset(self) -> None:
        with self._lock:
            self.events.clear()
            self.seen_event_ids.clear()
            self.heartbeats.clear()
            self.inventories.clear()
            self.config_requests = 0
            self.config_304_count = 0
            self.canary_hits.clear()
            self.schema_violations.clear()
            self._faults.clear()

    def coverage_for_sensor(self, sensor_id: str) -> dict[str, Any]:
        with self._lock:
            latest = self.heartbeats[-1] if self.heartbeats else None
            capabilities = (
                [h["package"] for h in latest.get("hooks", []) if h.get("state") == "active"]
                if latest
                else []
            )
            drops = int(latest.get("stats", {}).get("events_dropped", 0)) if latest else 0
            return {
                "sensor_id": sensor_id,
                "kind": "firewall",
                "mode": self.reporting_mode,
                "heartbeat_status": "healthy" if latest else "pending",
                "last_heartbeat_at": latest.get("window", {}).get("to") if latest else None,
                "event_rate": len(self.events),
                "drops": drops,
                "capabilities": capabilities,
            }
