"""Fail-open Tenant IDOR SQL check boundary delegating 100% of AST logic to `zasp-core`.

Zero-cost fast path (`not runtime.has_tenant_idor_rules`) when no protected tables are configured.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import bypass_hooks, get_request_context, is_bypassing_hooks
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.fail_open import get_fault_injector
from zasp_firewall.runtime import get_runtime

_ALLOW: dict[str, Any] = {"action": "allow"}


def _utc_iso_ms() -> str:
    now = datetime.now(timezone.utc)
    return f"{now.strftime('%Y-%m-%dT%H:%M:%S')}.{now.microsecond // 1000:03d}Z"


def _coerce_param_value(val: Any) -> str:
    if val is None:
        return ""
    return str(val)


def extract_dbapi_params(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    positional_varargs: bool = False,
) -> tuple[list[str] | None, dict[str, str] | None]:
    """Extract bound SQL parameters from DB-API 2.0 or asyncpg call arguments."""
    if positional_varargs:
        if not args:
            return None, None
        return [_coerce_param_value(v) for v in args], None

    raw = args[0] if args else kwargs.get("params") or kwargs.get("parameters")
    if raw is None:
        return None, None
    if isinstance(raw, Mapping):
        return None, {str(k): _coerce_param_value(v) for k, v in raw.items()}
    if isinstance(raw, (list, tuple)):
        return [_coerce_param_value(v) for v in raw], None
    return None, None


def check_tenant_idor(
    *,
    sql: str,
    dialect: str | None,
    sink_package: str,
    sink_operation: str,
    params: list[str] | None = None,
    named_params: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Ask `zasp-core` whether `sql` violates tenant isolation; fails open on any error."""
    runtime = get_runtime()
    if (
        not runtime.has_tenant_idor_rules
        or runtime.is_kill_switched()
        or is_bypassing_hooks()
        or runtime.is_hook_disabled(sink_package)
    ):
        return _ALLOW

    ctx = get_request_context()
    if ctx is None or not ctx.tenant_id or not sql:
        return _ALLOW

    engine = runtime.engine
    if engine is None or not hasattr(engine, "check_tenant_idor_json"):
        return _ALLOW

    started = time.perf_counter()
    try:
        with bypass_hooks():
            injector = get_fault_injector()
            if injector is not None:
                injector()

            req_meta = json.loads(ctx.to_request_json())
            actor_json = ctx.to_actor_json()
            actor_meta = json.loads(actor_json) if actor_json else None
            req_obj: dict[str, Any] = {
                "sql": sql,
                "dialect": dialect,
                "tenant_id": ctx.tenant_id,
                "sink_package": sink_package,
                "sink_operation": sink_operation,
                "service": runtime.config.service,
                "event_id": str(uuid.uuid4()),
                "timestamp": _utc_iso_ms(),
            }
            if params is not None:
                req_obj["params"] = params
            if named_params is not None:
                req_obj["named_params"] = named_params
            if req_meta:
                req_obj["request"] = req_meta
            if actor_meta:
                req_obj["actor"] = actor_meta

            verdict: dict[str, Any] = json.loads(engine.check_tenant_idor_json(json.dumps(req_obj)))
    except FirewallBlockedError:
        raise
    except Exception as exc:
        runtime.internal_errors += 1
        runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
        log_safe(
            logging.WARNING,
            f"zasp-firewall fail-open on {sink_package}.tenant_idor: {type(exc).__name__}",
            token=runtime.config.zasp_token,
        )
        return _ALLOW

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    runtime.record_hook_success(sink_package)

    action = str(verdict.get("action", "allow"))
    if action == "allow":
        return _ALLOW

    rule_id = str(verdict.get("rule_id") or "tenant_idor")
    runtime.stats.record_sink_check(
        sink_kind="sql",
        checked=True,
        detected=action in {"block", "monitor"},
        blocked=action == "block",
        latency_us=elapsed_ms * 1000.0,
    )
    if action in {"block", "monitor"}:
        from zasp_firewall.ux import capture_app_callsite, format_detection_line

        line = format_detection_line(
            action=action,
            rule_id=rule_id,
            method=ctx.method,
            route=ctx.route,
            callsite=capture_app_callsite(),
            request_id=ctx.request_id,
            agent_id=ctx.agent_id,
        )
        log_safe(logging.WARNING, line, token=runtime.config.zasp_token)
        runtime.notify_reporter()

    if action == "block":
        raise FirewallBlockedError(rule_id=rule_id, request_id=ctx.request_id)
    return verdict
