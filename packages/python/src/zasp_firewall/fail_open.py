"""Fail-open sink check boundary delegating all verdicts to `zasp_core`."""

from __future__ import annotations

import contextvars
import json
import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import get_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.runtime import get_runtime

FaultInjector = Callable[[], None]
_FAULT_INJECTOR: FaultInjector | None = None
_IN_CHECK_SINK: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_check_sink",
    default=False,
)


def set_fault_injector(injector: FaultInjector | None) -> None:
    """Install or clear a test-only fault injector inside the fail-open boundary."""
    global _FAULT_INJECTOR
    _FAULT_INJECTOR = injector


def check_sink(
    *,
    sink_kind: str,
    sink_package: str,
    sink_operation: str,
    payload: str,
    dialect: str | None = None,
    argv: list[str] | None = None,
    resolved_ips: list[str] | None = None,
) -> dict[str, Any]:
    """Ask `zasp-core` for a verdict. Raises ONLY `FirewallBlockedError`; fails open otherwise."""
    if _IN_CHECK_SINK.get():
        return {"action": "allow"}

    ctx = get_request_context()
    if ctx is None or not ctx.inputs or (not payload and not argv):
        return {"action": "allow"}

    runtime = get_runtime()
    if runtime.config.disabled or runtime.config.mode == "off":
        return {"action": "allow"}

    guard_token = _IN_CHECK_SINK.set(True)
    try:
        try:
            if _FAULT_INJECTOR is not None:
                _FAULT_INJECTOR()

            engine = runtime.engine
            if engine is None:
                return {"action": "allow"}

            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            event_id = str(uuid.uuid4())

            raw_verdict = engine.check_sink_json(
                ctx.inputs,
                sink_kind,
                sink_package,
                sink_operation,
                payload,
                dialect,
                runtime.config.service,
                ctx.to_request_json(),
                ctx.to_actor_json(),
                event_id,
                timestamp,
                argv,
                resolved_ips,
            )
            verdict: dict[str, Any] = json.loads(raw_verdict)
        except FirewallBlockedError:
            raise
        except Exception as exc:
            runtime.internal_errors += 1
            log_safe(
                logging.WARNING,
                f"zasp-firewall fail-open on {sink_package}.{sink_operation}: {type(exc).__name__}",
                token=runtime.config.zasp_token,
            )
            return {"action": "allow"}

        action = verdict.get("action", "allow")
        rule_id = verdict.get("rule_id") or "unknown"
        if action in {"block", "monitor"}:
            _log_detection(
                action,
                rule_id,
                verdict.get("input_source"),
                ctx.method,
                ctx.route,
                ctx.request_id,
                runtime.config.zasp_token,
            )
            runtime.notify_reporter()

        if action == "block":
            raise FirewallBlockedError(rule_id=rule_id, request_id=ctx.request_id)

        return verdict
    finally:
        _IN_CHECK_SINK.reset(guard_token)


def _log_detection(
    action: str,
    rule_id: str,
    input_source: dict[str, Any] | None,
    method: str,
    route: str,
    request_id: str,
    token: str | None = None,
) -> None:
    label = "BLOCKED" if action == "block" else "MONITORED"
    inp_desc = ""
    if isinstance(input_source, dict):
        src = input_source.get("source", "unknown")
        path = input_source.get("path", "unknown")
        inp_desc = f" · input {src}.{path}"
    route_desc = f"{method} {route}".strip() or "unknown"
    log_safe(
        logging.WARNING,
        f"zasp-firewall {label} {rule_id} · {route_desc}{inp_desc} · {request_id}",
        token=token,
    )
