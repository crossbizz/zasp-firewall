"""Singleton runtime holding the native Rust Engine, config, breaker, and hook statuses."""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from collections.abc import Callable
from typing import Any

from zasp_firewall.circuit_breaker import HookCircuitBreaker
from zasp_firewall.config import AgentConfig, log_safe
from zasp_firewall.discovery import DiscoveryTracker

BlockHandler = Callable[[Any], Any]


class FirewallRuntime:
    """Coordinates the native `_core.Engine`, active hooks, circuit breaker, and config."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.instance_id: str = str(uuid.uuid4())
        self.config: AgentConfig = AgentConfig.from_env()
        self.protected: bool = False
        self.active_hooks: list[str] = []
        self.hook_statuses: dict[str, dict[str, Any]] = {}
        self.block_handler: BlockHandler | None = None
        self.internal_errors: int = 0
        self.checks_timed_out: int = 0
        self.circuit_breaker: HookCircuitBreaker = HookCircuitBreaker()
        self.discovery: DiscoveryTracker = DiscoveryTracker()
        self._kill_switch_active: bool = self.config.disabled or self.config.mode == "off"
        self._check_deadline_ms: float = self.config.check_deadline_ms
        self._engine: Any = None
        self._reporter: Any = None

        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    def _reset_after_fork(self) -> None:
        """Ensure locks remain deadlock-free in forked child processes."""
        self._lock = threading.Lock()
        self.circuit_breaker.reset_lock_after_fork()
        self.discovery.reset_lock_after_fork()

    @property
    def engine(self) -> Any:
        if self._engine is None:
            self._init_engine()
        return self._engine

    def _init_engine(self) -> None:
        with self._lock:
            if self._engine is not None:
                return
            try:
                from zasp_firewall import _core

                self._engine = _core.Engine(self.config.to_core_config_json())
            except Exception as exc:
                self.internal_errors += 1
                log_safe(
                    logging.WARNING,
                    f"zasp-firewall native core unavailable; running inert ({exc})",
                )
                self._engine = None

    def reload_env_config(self) -> None:
        """Re-read environment variables and atomically swap core config."""
        self.config = AgentConfig.from_env()
        self._kill_switch_active = self.config.disabled or self.config.mode == "off"
        self._check_deadline_ms = self.config.check_deadline_ms
        eng = self.engine
        if eng is not None:
            eng.swap_config_json(self.config.to_core_config_json())

    def swap_config_json(self, raw_json: str) -> int:
        """Validate and atomically swap a `config.v1` JSON bundle; rejects invalid configs."""
        eng = self.engine
        if eng is None:
            raise RuntimeError("zasp-firewall native core unavailable")
        version = int(eng.swap_config_json(raw_json))
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            enabled = bool(parsed.get("enabled", True))
            kill_switch = bool(parsed.get("kill_switch", False))
            default_mode = str(parsed.get("default_mode", "block")).lower()
            rules = parsed.get("rules")
            any_rule_active = isinstance(rules, dict) and any(
                isinstance(r, dict) and str(r.get("mode", "")).lower() != "off"
                for r in rules.values()
            )
            all_rules_off = default_mode == "off" and not any_rule_active
            self._kill_switch_active = (not enabled) or kill_switch or all_rules_off
            if isinstance(parsed.get("check_deadline_ms"), (int, float)):
                self._check_deadline_ms = max(0.0, float(parsed["check_deadline_ms"]))
        return version

    def is_kill_switched(self) -> bool:
        """Fast-path global kill-switch check (zero Rust/IO crossing)."""
        return self._kill_switch_active or self.config.disabled or self.config.mode == "off"

    def set_kill_switch(self, active: bool) -> None:
        """Immediately toggle the global kill switch on or off."""
        self._kill_switch_active = bool(active)
        eng = self.engine
        if eng is not None:
            payload = json.loads(self.config.to_core_config_json())
            payload["kill_switch"] = self._kill_switch_active
            payload["enabled"] = not self._kill_switch_active
            try:
                eng.swap_config_json(json.dumps(payload))
            except Exception:
                return

    def get_check_deadline_ms(self) -> float:
        return self._check_deadline_ms

    def set_check_deadline_ms(self, deadline_ms: float) -> None:
        self._check_deadline_ms = max(0.0, float(deadline_ms))

    def record_hook_status(
        self,
        package: str,
        *,
        version: str,
        state: str,
        supported_range: str | None = None,
    ) -> None:
        """Record a hook's status matching `spec/heartbeat.v1.schema.json`."""
        entry: dict[str, Any] = {
            "package": package,
            "version": version,
            "state": state,
        }
        if supported_range is not None:
            entry["supported_range"] = supported_range
        with self._lock:
            self.hook_statuses[package] = entry
            if state == "active" and package not in self.active_hooks:
                self.active_hooks.append(package)

    def register_hook(self, name: str, *, version: str = "builtin") -> None:
        self.record_hook_status(name, version=version, state="active")

    def get_hook_statuses(self) -> list[dict[str, Any]]:
        """Return hook status entries suitable for heartbeat, inventory, and doctor reporting."""
        with self._lock:
            result = [dict(entry) for entry in self.hook_statuses.values()]
        for item in result:
            pkg = str(item["package"])
            if self.circuit_breaker.is_open(pkg):
                item["state"] = "disabled_errors"
            elif item["state"] == "disabled_errors":
                item["state"] = "active"
        return sorted(result, key=lambda x: str(x["package"]))

    def is_hook_disabled(self, package: str) -> bool:
        return self.circuit_breaker.is_open(package)

    def record_hook_failure(self, package: str, *, reason: str = "error") -> bool:
        """Record an internal error or timeout for `package`; trips breaker after threshold."""
        tripped = self.circuit_breaker.record_failure(package)
        if tripped:
            with self._lock:
                existing = self.hook_statuses.get(package)
                version = str(existing["version"]) if existing else "unknown"
                self.hook_statuses[package] = {
                    "package": package,
                    "version": version,
                    "state": "disabled_errors",
                }
            log_safe(
                logging.WARNING,
                f"zasp-firewall circuit breaker opened for hook '{package}' ({reason}); "
                "hook disabled, remaining hooks active",
                token=self.config.zasp_token,
            )
        return tripped

    def record_hook_success(self, package: str) -> None:
        self.circuit_breaker.record_success(package)

    def reset_circuit_breaker(self, package: str | None = None) -> None:
        self.circuit_breaker.reset(package)
        with self._lock:
            targets = [package] if package is not None else list(self.hook_statuses.keys())
            for pkg in targets:
                entry = self.hook_statuses.get(pkg)
                if entry and entry.get("state") == "disabled_errors":
                    entry["state"] = "active"

    def drain_event_batch(self, max_events: int = 100) -> dict[str, Any]:
        """Drain buffered detection events as a schema-valid `events.v1` dict."""
        eng = self.engine
        if eng is None:
            return {
                "schema": "zasp.firewall.events/v1",
                "instance_id": self.instance_id,
                "events": [],
            }
        raw = eng.drain_event_batch_json(self.instance_id, max_events)
        return json.loads(raw)

    def buffered_events(self) -> int:
        eng = self.engine
        return int(eng.buffered_events()) if eng is not None else 0

    def dropped_events(self) -> int:
        eng = self.engine
        return int(eng.dropped_events()) if eng is not None else 0

    def start_reporter(self) -> None:
        from zasp_firewall.reporter import EventReporter

        with self._lock:
            if self._reporter is None:
                self._reporter = EventReporter(self)
            reporter = self._reporter
        if reporter.is_configured():
            reporter.start()

    def notify_reporter(self) -> None:
        reporter = self._reporter
        if reporter is not None:
            reporter.notify()

    def flush_reporter(self) -> bool:
        reporter = self._reporter
        if reporter is None:
            return False
        return bool(reporter.flush_once())

    def record_model_call(self, provider: str | None, model: str | None) -> None:
        """Record an observed LLM `(provider, model)` call for discovery inventory."""
        self.discovery.record_model_call(provider, model)

    def get_discovered_models(self) -> list[dict[str, Any]]:
        """Return observed LLM `(provider, model)` entries."""
        return self.discovery.snapshot_models()

    def record_mcp_server(
        self,
        identity: str | None,
        *,
        transport: str = "stdio",
        tools: list[str] | None = None,
    ) -> None:
        """Record an observed MCP server and tool names (never CLI args, env, or tool args)."""
        self.discovery.record_mcp_server(identity, transport=transport, tools=tools)

    def get_discovered_mcp_servers(self) -> list[dict[str, Any]]:
        """Return observed MCP server & tool discovery entries."""
        return self.discovery.snapshot_mcp_servers()

    def build_inventory_payload(self, *, agent_id: str | None = None) -> dict[str, Any]:
        """Build a schema-valid `zasp.firewall.inventory/v1` payload."""
        return self.discovery.build_inventory_payload(
            instance_id=self.instance_id,
            service=self.config.service,
            agent_id=agent_id,
        )

    def flush_inventory(self) -> bool:
        """Ship discovered inventory to `/api/v1/firewall/inventory` if Zasp is configured."""
        from zasp_firewall.reporter import EventReporter

        with self._lock:
            if self._reporter is None:
                self._reporter = EventReporter(self)
            reporter = self._reporter
        return bool(reporter.flush_inventory())

    def stop_reporter(self, *, flush: bool = False) -> None:
        reporter = self._reporter
        if reporter is not None:
            reporter.stop(flush=flush)

    def log_startup(self) -> None:
        hooks_str = ", ".join(self.active_hooks) if self.active_hooks else "none"
        unsupported = [
            f"{h['package']}@{h['version']}"
            for h in self.get_hook_statuses()
            if h["state"] == "unsupported_version"
        ]
        unsupported_suffix = f" · unsupported: {', '.join(unsupported)}" if unsupported else ""
        zasp_status = (
            "configured"
            if (self.config.zasp_url and self.config.zasp_token)
            else "not configured (findings in this log)"
        )
        mode_str = "off" if self.is_kill_switched() else self.config.mode
        log_safe(
            logging.INFO,
            f"zasp-firewall 0.1.0 active · mode={mode_str} · "
            f"hooks: {hooks_str}{unsupported_suffix} · zasp: {zasp_status}",
            token=self.config.zasp_token,
        )


_RUNTIME = FirewallRuntime()


def get_runtime() -> FirewallRuntime:
    """Return the process-wide `FirewallRuntime` singleton."""
    return _RUNTIME
