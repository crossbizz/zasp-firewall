"""Singleton runtime holding the native Rust Engine, config, breaker, and hook statuses."""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from collections.abc import Callable
from typing import Any

from zasp_firewall import hook_registry, policy_state
from zasp_firewall.circuit_breaker import HookCircuitBreaker
from zasp_firewall.config import AgentConfig, log_safe
from zasp_firewall.discovery import DiscoveryTracker
from zasp_firewall.exporters import Exporter, build_default_exporter
from zasp_firewall.heartbeat import SinkStatsTracker, build_heartbeat_payload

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
        self.stats: SinkStatsTracker = SinkStatsTracker()
        self._kill_switch_active: bool = self.config.disabled or self.config.mode == "off"
        self._check_deadline_ms: float = self.config.check_deadline_ms
        self.effective_mode: str = "off" if self._kill_switch_active else self.config.mode
        self.policy_source: str = "defaults"
        self.policy_hash: str = ""
        self.config_etag: str | None = None
        self.policy_last_error: str | None = None
        self.policy_error_count: int = 0
        self.policy_reload_count: int = 0
        self.has_ingress_rules: bool = False
        self.has_rate_limits: bool = False
        self.has_tenant_idor_rules: bool = False
        self.reporting_file_path: str | None = self.config.log_file
        self.heartbeat_seconds: int = 60
        self._engine: Any = None
        self._reporter: Any = None
        self._policy_watcher: Any = None
        self._remote_policy_poller: Any = None
        self._custom_exporter: Exporter | None = None
        self._cached_default_exporter: Exporter | None = None
        self._cached_exporter_key: tuple[Any, ...] | None = None

        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    def _reset_after_fork(self) -> None:
        """Ensure locks, IDs, and exporters remain deadlock-free in forked child processes."""
        self._lock = threading.Lock()
        self.instance_id = str(uuid.uuid4())
        self.circuit_breaker.reset_lock_after_fork()
        self.discovery.reset_lock_after_fork()
        self.stats.reset_lock_after_fork()
        self._policy_watcher = None
        self._remote_policy_poller = None
        self._cached_default_exporter = None
        self._cached_exporter_key = None
        if self._engine is not None:
            try:
                self._engine.drain_event_batch_json(self.instance_id, 1000)
            except Exception:
                pass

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
        """Re-read environment variables and local policy file, swapping core config atomically."""
        from zasp_firewall.policy_watcher import resolve_policy_file_path, sha256_text

        self.config = AgentConfig.from_env()
        self._kill_switch_active = self.config.disabled or self.config.mode == "off"
        self._check_deadline_ms = self.config.check_deadline_ms
        self.effective_mode = "off" if self._kill_switch_active else self.config.mode
        self.policy_source = "defaults"
        self.policy_last_error = None
        self.has_ingress_rules = False
        self.has_rate_limits = False
        self.has_tenant_idor_rules = False
        self.reporting_file_path = self.config.log_file
        self.heartbeat_seconds = 60
        base_json = self.config.to_core_config_json()
        self.policy_hash = sha256_text(base_json)
        eng = self.engine
        if eng is not None:
            eng.swap_config_json(base_json)

        policy_path = resolve_policy_file_path(self.config)
        if policy_path is not None and policy_path.is_file():
            try:
                raw_toml = policy_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                self.record_policy_error(
                    f"unable to read policy file '{policy_path}': {exc}",
                    source=f"file:{policy_path}",
                )
            else:
                self.try_apply_policy_toml(raw_toml, source=f"file:{policy_path}")

    def _sync_state_from_config_dict(self, parsed: dict[str, Any]) -> None:
        policy_state.sync_runtime_from_config_dict(self, parsed)

    def swap_config_json(self, raw_json: str) -> int:
        """Validate and atomically swap a `config.v1` JSON bundle; rejects invalid configs."""
        from zasp_firewall.policy_watcher import sha256_text

        eng = self.engine
        if eng is None:
            raise RuntimeError("zasp-firewall native core unavailable")
        version = int(eng.swap_config_json(raw_json))
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            self._sync_state_from_config_dict(parsed)
        self.policy_hash = sha256_text(raw_json)
        self.policy_last_error = None
        return version

    def apply_policy_toml(self, raw_toml: str, *, source: str = "toml") -> int:
        """Parse, validate, and atomically swap a `zasp-firewall.toml` policy in `zasp-core`."""
        from zasp_firewall.policy_watcher import sha256_text

        eng = self.engine
        if eng is None:
            raise RuntimeError("zasp-firewall native core unavailable")
        version = int(eng.apply_policy_toml(raw_toml, self.config.explicit_env_mode))
        parsed = json.loads(eng.config_json())
        if isinstance(parsed, dict):
            self._sync_state_from_config_dict(parsed)
        self.policy_source = source
        self.policy_hash = sha256_text(raw_toml)
        self.policy_last_error = None
        self.policy_reload_count += 1
        return version

    def record_policy_error(self, message: str, *, source: str = "policy") -> None:
        policy_state.record_runtime_policy_error(self, message, source=source)

    def try_apply_policy_toml(self, raw_toml: str, *, source: str = "toml") -> bool:
        """Fail-safe TOML policy reload; keeps previous active policy intact on any error."""
        try:
            version = self.apply_policy_toml(raw_toml, source=source)
        except Exception as exc:
            self.record_policy_error(str(exc), source=source)
            return False
        log_safe(
            logging.INFO,
            f"zasp-firewall loaded policy from {source} · mode={self.effective_mode} "
            f"· version={version}",
            token=self.config.zasp_token,
        )
        return True

    def start_policy_watcher(self) -> None:
        policy_state.start_runtime_policy_watcher(self)

    def stop_policy_watcher(self) -> None:
        policy_state.stop_runtime_policy_watcher(self)

    def try_apply_remote_config_json(self, raw_json: str, *, etag: str | None = None) -> bool:
        """Fail-safe remote `config.v1` JSON apply via `zasp-core`; keeps prior policy on error."""
        from zasp_firewall.policy_watcher import sha256_text

        eng = self.engine
        if eng is None:
            self.record_policy_error("zasp-firewall native core unavailable", source="remote")
            return False
        try:
            version = int(eng.apply_remote_config_json(raw_json))
            parsed = json.loads(eng.config_json())
            if isinstance(parsed, dict):
                self._sync_state_from_config_dict(parsed)
        except Exception as exc:
            self.record_policy_error(str(exc), source="remote")
            return False
        self.policy_source = "remote"
        self.policy_hash = sha256_text(raw_json)
        self.config_etag = etag
        self.policy_last_error = None
        self.policy_reload_count += 1
        log_safe(
            logging.INFO,
            f"zasp-firewall loaded policy from remote · mode={self.effective_mode} "
            f"· version={version}",
            token=self.config.zasp_token,
        )
        return True

    def start_remote_policy_poller(self) -> None:
        from zasp_firewall.remote_policy import start_runtime_remote_policy_poller

        start_runtime_remote_policy_poller(self)

    def stop_remote_policy_poller(self) -> None:
        from zasp_firewall.remote_policy import stop_runtime_remote_policy_poller

        stop_runtime_remote_policy_poller(self)

    def is_kill_switched(self) -> bool:
        """Fast-path global kill-switch check (zero Rust/IO crossing)."""
        return self._kill_switch_active or self.config.disabled

    def set_kill_switch(self, active: bool) -> None:
        """Immediately toggle the global kill switch on or off."""
        self._kill_switch_active = bool(active)
        self.effective_mode = "off" if self._kill_switch_active else self.config.mode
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
        hook_registry.record_hook_status(
            self, package, version=version, state=state, supported_range=supported_range
        )

    def register_hook(self, name: str, *, version: str = "builtin") -> None:
        self.record_hook_status(name, version=version, state="active")

    def get_hook_statuses(self) -> list[dict[str, Any]]:
        return hook_registry.get_hook_statuses(self)

    def is_hook_disabled(self, package: str) -> bool:
        return self.circuit_breaker.is_open(package)

    def record_hook_failure(self, package: str, *, reason: str = "error") -> bool:
        return hook_registry.record_hook_failure(self, package, reason=reason)

    def record_hook_success(self, package: str) -> None:
        self.circuit_breaker.record_success(package)

    def reset_circuit_breaker(self, package: str | None = None) -> None:
        hook_registry.reset_circuit_breaker(self, package)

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

    def total_dropped_events(self) -> int:
        reporter_drops = int(self._reporter.dropped_events) if self._reporter is not None else 0
        return self.dropped_events() + reporter_drops

    def set_exporter(self, exporter: Exporter | None) -> None:
        """Override the active telemetry exporter (pass `None` to restore auto-selection)."""
        with self._lock:
            self._custom_exporter = exporter
            self._cached_default_exporter = None
            self._cached_exporter_key = None

    def get_exporter(self, *, timeout_s: float = 5.0) -> Exporter | None:
        """Return the configured custom or env/policy-derived `Exporter` adapter."""
        if self._custom_exporter is not None:
            return self._custom_exporter
        key = (
            self.config.disabled,
            self.config.zasp_url,
            self.config.zasp_token,
            self.reporting_file_path or self.config.log_file,
            timeout_s,
        )
        with self._lock:
            if self._cached_exporter_key != key:
                self._cached_default_exporter = build_default_exporter(
                    self.config,
                    reporting_file_path=self.reporting_file_path,
                    timeout_s=timeout_s,
                )
                self._cached_exporter_key = key
            return self._cached_default_exporter

    def _ensure_reporter(self) -> Any:
        from zasp_firewall.reporter import EventReporter

        with self._lock:
            if self._reporter is None:
                self._reporter = EventReporter(self)
            return self._reporter

    def start_reporter(self) -> None:
        reporter = self._ensure_reporter()
        if reporter.is_configured():
            reporter.start()

    def notify_reporter(self) -> None:
        reporter = self._reporter
        if reporter is not None:
            reporter.notify()

    def flush_reporter(self) -> bool:
        reporter = self._ensure_reporter()
        return bool(reporter.flush_once())

    def build_heartbeat_payload(self) -> dict[str, Any]:
        return build_heartbeat_payload(self)

    def flush_heartbeat(self) -> bool:
        return bool(self._ensure_reporter().flush_heartbeat())

    def record_model_call(self, provider: str | None, model: str | None) -> None:
        self.discovery.record_model_call(provider, model)

    def get_discovered_models(self) -> list[dict[str, Any]]:
        return self.discovery.snapshot_models()

    def record_mcp_server(
        self,
        identity: str | None,
        *,
        transport: str = "stdio",
        tools: list[str] | None = None,
    ) -> None:
        self.discovery.record_mcp_server(identity, transport=transport, tools=tools)

    def get_discovered_mcp_servers(self) -> list[dict[str, Any]]:
        return self.discovery.snapshot_mcp_servers()

    def get_discovered_routes(self) -> list[dict[str, Any]]:
        return self.discovery.snapshot_routes()

    def build_inventory_payload(self, *, agent_id: str | None = None) -> dict[str, Any]:
        return self.discovery.build_inventory_payload(
            instance_id=self.instance_id,
            service=self.config.service,
            agent_id=agent_id,
            hooks=self.get_hook_statuses(),
        )

    def flush_inventory(self) -> bool:
        return bool(self._ensure_reporter().flush_inventory())

    def stop_reporter(self, *, flush: bool = False, timeout_s: float = 0.5) -> None:
        reporter = self._reporter
        if reporter is not None:
            reporter.stop(flush=flush, timeout_s=timeout_s)

    def shutdown(self, *, timeout_ms: float = 500.0) -> None:
        """Stop background watchers and flush pending events within `timeout_ms`."""
        self.stop_remote_policy_poller()
        self.stop_policy_watcher()
        self.stop_reporter(flush=True, timeout_s=max(0.02, float(timeout_ms) / 1000.0))

    def log_startup(self) -> None:
        from zasp_firewall.ux import format_startup_line

        unsupported = [
            f"{h['package']}@{h['version']}"
            for h in self.get_hook_statuses()
            if h["state"] == "unsupported_version"
        ]
        mode_str = "off" if self.is_kill_switched() else self.effective_mode
        line = format_startup_line(
            version="0.1.0",
            mode=mode_str,
            hooks=self.active_hooks,
            zasp_url=self.config.zasp_url,
            zasp_token=self.config.zasp_token,
            unsupported=unsupported,
        )
        log_safe(logging.INFO, line, token=self.config.zasp_token)


_RUNTIME = FirewallRuntime()


def get_runtime() -> FirewallRuntime:
    """Return the process-wide `FirewallRuntime` singleton."""
    return _RUNTIME


def reset_runtime() -> FirewallRuntime:
    """Stop active watchers/pollers and replace the process runtime (primarily for tests)."""
    global _RUNTIME
    _RUNTIME.stop_remote_policy_poller()
    _RUNTIME.stop_policy_watcher()
    _RUNTIME.stop_reporter(flush=False, timeout_s=0.1)
    _RUNTIME = FirewallRuntime()
    return _RUNTIME
