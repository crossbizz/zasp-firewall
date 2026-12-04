"""Fail-open sink check boundary delegating all verdicts to `zasp_core`."""

from __future__ import annotations

import contextvars
import json
import logging
import time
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
_ALLOW_VERDICT_JSON = '{"action":"allow"}'
_ALLOW_VERDICT: dict[str, Any] = {"action": "allow"}
_CLASSIC_SINK_KINDS = frozenset({"sql", "shell", "path", "ssrf", "ingress"})
_CACHED_TS_SEC: int = -1
_CACHED_TS_ISO: str = "1970-01-01T00:00:00Z"


def _fast_utc_iso() -> str:
    global _CACHED_TS_SEC, _CACHED_TS_ISO
    sec = int(time.time())
    if sec != _CACHED_TS_SEC:
        _CACHED_TS_SEC = sec
        _CACHED_TS_ISO = datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _CACHED_TS_ISO


def set_fault_injector(injector: FaultInjector | None) -> None:
    """Install or clear a test-only fault injector inside the fail-open boundary."""
    global _FAULT_INJECTOR
    _FAULT_INJECTOR = injector


def get_fault_injector() -> FaultInjector | None:
    """Return the active test-only fault injector, if any."""
    return _FAULT_INJECTOR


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

    runtime = get_runtime()
    if runtime._kill_switch_active or (
        runtime.circuit_breaker._opened_at and runtime.is_hook_disabled(sink_package)
    ):
        return _ALLOW_VERDICT

    ctx = get_request_context()
    if ctx is None or not ctx.inputs or (not payload and not argv):
        return _ALLOW_VERDICT

    engine = runtime._engine if runtime._engine is not None else runtime.engine
    if engine is None:
        return _ALLOW_VERDICT

    deadline_ms = runtime._check_deadline_ms
    started = time.perf_counter()
    guard_token = _IN_CHECK_SINK.set(True)
    try:
        try:
            if _FAULT_INJECTOR is not None:
                _FAULT_INJECTOR()

            quick_fn = (
                getattr(engine, "quick_needs_full_check", None)
                if argv is None and resolved_ips is None and sink_kind in _CLASSIC_SINK_KINDS
                else None
            )
            if quick_fn is not None and not quick_fn(ctx.inputs, sink_kind, payload, dialect):
                verdict: dict[str, Any] = _ALLOW_VERDICT
            else:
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
                    str(uuid.uuid4()),
                    _fast_utc_iso(),
                    argv,
                    resolved_ips,
                )
                if raw_verdict == _ALLOW_VERDICT_JSON:
                    verdict = _ALLOW_VERDICT
                else:
                    verdict = json.loads(raw_verdict)
        except FirewallBlockedError:
            raise
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
            log_safe(
                logging.WARNING,
                f"zasp-firewall fail-open on {sink_package}.{sink_operation}: {type(exc).__name__}",
                token=runtime.config.zasp_token,
            )
            return {"action": "allow"}

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if deadline_ms > 0.0 and elapsed_ms > deadline_ms:
            runtime.checks_timed_out += 1
            runtime.record_hook_failure(sink_package, reason="deadline_exceeded")
            log_safe(
                logging.WARNING,
                f"zasp-firewall check deadline exceeded on {sink_package}.{sink_operation} "
                f"({elapsed_ms:.2f}ms > {deadline_ms:.2f}ms); failing open",
                token=runtime.config.zasp_token,
            )
            return {"action": "allow"}

        if runtime.circuit_breaker._failures:
            runtime.record_hook_success(sink_package)

        action = verdict.get("action", "allow")
        if action == "allow":
            runtime.stats.record_sink_check(
                sink_kind=sink_kind,
                checked=True,
                detected=False,
                blocked=False,
                latency_us=elapsed_ms * 1000.0,
            )
            return verdict

        runtime.stats.record_sink_check(
            sink_kind=sink_kind,
            checked=True,
            detected=action in {"block", "monitor", "redact"},
            blocked=action == "block",
            latency_us=elapsed_ms * 1000.0,
        )
        if action in {"block", "monitor"}:
            rule_id = verdict.get("rule_id") or "unknown"
            _log_detection(
                action,
                rule_id,
                verdict.get("input_source"),
                ctx.method,
                ctx.route,
                ctx.request_id,
                agent_id=ctx.agent_id,
                token=runtime.config.zasp_token,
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
    *,
    agent_id: str | None = None,
    token: str | None = None,
) -> None:
    from zasp_firewall.ux import capture_app_callsite, format_detection_line

    inp_src: str | None = None
    if isinstance(input_source, dict):
        src = input_source.get("source", "unknown")
        path = input_source.get("path", "unknown")
        inp_src = f"{src}.{path}"
    line = format_detection_line(
        action=action,
        rule_id=rule_id,
        method=method,
        route=route,
        input_source=inp_src,
        callsite=capture_app_callsite(),
        request_id=request_id,
        agent_id=agent_id,
    )
    log_safe(logging.WARNING, line, token=token)
