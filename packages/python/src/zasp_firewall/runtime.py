"""Singleton runtime holding the native Rust Engine, config, and active hook state."""

from __future__ import annotations

import json
import logging
import threading
import uuid
from collections.abc import Callable
from typing import Any

from zasp_firewall.config import AgentConfig, log_safe

BlockHandler = Callable[[Any], Any]


class FirewallRuntime:
    """Coordinates the native `_core.Engine`, active hooks, and configuration."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.instance_id: str = str(uuid.uuid4())
        self.config: AgentConfig = AgentConfig.from_env()
        self.protected: bool = False
        self.active_hooks: list[str] = []
        self.block_handler: BlockHandler | None = None
        self.internal_errors: int = 0
        self._engine: Any = None
        self._reporter: Any = None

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
        eng = self.engine
        if eng is not None:
            eng.swap_config_json(self.config.to_core_config_json())

    def register_hook(self, name: str) -> None:
        with self._lock:
            if name not in self.active_hooks:
                self.active_hooks.append(name)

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

    def stop_reporter(self, *, flush: bool = False) -> None:
        reporter = self._reporter
        if reporter is not None:
            reporter.stop(flush=flush)

    def log_startup(self) -> None:
        hooks_str = ", ".join(self.active_hooks) if self.active_hooks else "none"
        zasp_status = (
            "configured"
            if (self.config.zasp_url and self.config.zasp_token)
            else "not configured (findings in this log)"
        )
        log_safe(
            logging.INFO,
            f"zasp-firewall 0.1.0 active · mode={self.config.mode} · "
            f"hooks: {hooks_str} · zasp: {zasp_status}",
            token=self.config.zasp_token,
        )


_RUNTIME = FirewallRuntime()


def get_runtime() -> FirewallRuntime:
    """Return the process-wide `FirewallRuntime` singleton."""
    return _RUNTIME
