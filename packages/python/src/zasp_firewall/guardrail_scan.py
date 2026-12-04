"""Fail-open AI guardrail text & streaming scanning delegated to `zasp_core`."""

from __future__ import annotations

import contextvars
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import get_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.fail_open import get_fault_injector
from zasp_firewall.runtime import get_runtime

_IN_SCAN_TEXT: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_scan_text",
    default=False,
)


def scan_text(
    *,
    direction: str,
    text: str,
    sink_package: str,
    sink_operation: str,
    provider: str | None = None,
    model: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Scan `text` via Rust `zasp-core`.

    Returns `(effective_text, verdict)` where `effective_text` is the redacted string when
    `action == "redact"` or the original `text` otherwise. Raises ONLY `FirewallBlockedError`
    when `action == "block"`; fails open on all internal errors or deadline timeouts.
    """
    if not text or _IN_SCAN_TEXT.get():
        return text, {"action": "allow"}

    runtime = get_runtime()
    if runtime.is_kill_switched() or runtime.is_hook_disabled(sink_package):
        return text, {"action": "allow"}

    engine = runtime.engine
    if engine is None:
        return text, {"action": "allow"}

    ctx = get_request_context()
    request_id = ctx.request_id if ctx is not None else "no-request"
    deadline_ms = runtime.get_check_deadline_ms()
    started = time.perf_counter()
    guard_token = _IN_SCAN_TEXT.set(True)
    try:
        try:
            injector = get_fault_injector()
            if injector is not None:
                injector()

            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            event_id = str(uuid.uuid4())
            raw_verdict = engine.scan_text_json(
                direction,
                text,
                sink_package,
                sink_operation,
                provider,
                model,
                ctx.agent_id if ctx is not None else None,
                runtime.config.service,
                ctx.to_request_json() if ctx is not None else None,
                ctx.to_actor_json() if ctx is not None else None,
                event_id,
                timestamp,
            )
            verdict: dict[str, Any] = json.loads(raw_verdict)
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
            return text, {"action": "allow"}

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
            return text, {"action": "allow"}

        runtime.record_hook_success(sink_package)
        action = str(verdict.get("action", "allow"))
        rule_id = str(verdict.get("rule_id") or "unknown")
        runtime.stats.record_sink_check(
            sink_kind="llm",
            checked=True,
            detected=action in {"block", "redact", "monitor"},
            blocked=action == "block",
            latency_us=elapsed_ms * 1000.0,
        )

        if action in {"block", "redact", "monitor"}:
            from zasp_firewall.ux import capture_app_callsite, format_detection_line

            line = format_detection_line(
                action=action,
                rule_id=rule_id,
                method=ctx.method if ctx is not None else None,
                route=ctx.route if ctx is not None else f"llm:{provider or sink_package}",
                input_source=f"llm.{direction}",
                callsite=capture_app_callsite(),
                request_id=request_id,
                agent_id=ctx.agent_id if ctx is not None else None,
            )
            log_safe(logging.WARNING, line, token=runtime.config.zasp_token)
            runtime.notify_reporter()

        if action == "block":
            raise FirewallBlockedError(rule_id=rule_id, request_id=request_id)

        if action == "redact" and isinstance(verdict.get("redacted_text"), str):
            return verdict["redacted_text"], verdict

        return text, verdict
    finally:
        _IN_SCAN_TEXT.reset(guard_token)


class FailOpenStreamScanner:
    """Fail-open wrapper around the Rust stateful `StreamScanner`."""

    def __init__(
        self,
        *,
        direction: str,
        sink_package: str,
        sink_operation: str,
        provider: str | None = None,
        model: str | None = None,
    ) -> None:
        self._direction = direction
        self._sink_package = sink_package
        self._sink_operation = sink_operation
        self._provider = provider
        self._model = model
        self._scanner: Any = None
        self._failed_open: bool = False

        runtime = get_runtime()
        if runtime.is_kill_switched() or runtime.is_hook_disabled(sink_package):
            self._failed_open = True
            return

        engine = runtime.engine
        if engine is None:
            self._failed_open = True
            return

        try:
            injector = get_fault_injector()
            if injector is not None:
                injector()
            self._scanner = engine.new_stream_scanner(direction)
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
            self._failed_open = True

    def push_chunk(self, chunk: str) -> str:
        """Feed `chunk` into Rust `StreamScanner` and return safe-to-emit output."""
        if not chunk:
            return ""
        if self._failed_open or self._scanner is None:
            return chunk
        runtime = get_runtime()
        if runtime.is_kill_switched() or runtime.is_hook_disabled(self._sink_package):
            return chunk

        ctx = get_request_context()
        request_id = ctx.request_id if ctx is not None else "no-request"
        try:
            injector = get_fault_injector()
            if injector is not None:
                injector()
            res = json.loads(self._scanner.push_chunk(chunk))
        except FirewallBlockedError:
            raise
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(self._sink_package, reason=type(exc).__name__)
            self._failed_open = True
            return chunk

        return self._handle_result(res, request_id)

    def finish(self) -> str:
        """Flush trailing held-back bytes at end-of-stream."""
        if self._failed_open or self._scanner is None:
            return ""
        runtime = get_runtime()
        ctx = get_request_context()
        request_id = ctx.request_id if ctx is not None else "no-request"
        try:
            res = json.loads(self._scanner.finish())
        except FirewallBlockedError:
            raise
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(self._sink_package, reason=type(exc).__name__)
            self._failed_open = True
            return ""

        return self._handle_result(res, request_id)

    def _handle_result(self, res: dict[str, Any], request_id: str) -> str:
        runtime = get_runtime()
        action = str(res.get("action", "allow"))
        rule_id = str(res.get("rule_id") or "unknown")
        if action in {"block", "redact", "monitor"}:
            provider = self._provider or self._sink_package
            log_safe(
                logging.WARNING,
                f"zasp-firewall {action.upper()} {rule_id} · llm:{provider} "
                f"({self._direction}:stream) · {request_id}",
                token=runtime.config.zasp_token,
            )
            runtime.notify_reporter()
        if action == "block":
            raise FirewallBlockedError(rule_id=rule_id, request_id=request_id)
        return str(res.get("output", ""))


def create_stream_scanner(
    *,
    direction: str = "output",
    sink_package: str,
    sink_operation: str,
    provider: str | None = None,
    model: str | None = None,
) -> FailOpenStreamScanner:
    """Create a fail-open streaming guardrail scanner backed by Rust `zasp-core`."""
    return FailOpenStreamScanner(
        direction=direction,
        sink_package=sink_package,
        sink_operation=sink_operation,
        provider=provider,
        model=model,
    )
