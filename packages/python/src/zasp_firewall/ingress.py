"""Ingress access control boundary (blocked users, IP/CIDR ranges, bot lists).

Delegates 100% of CIDR parsing, XFF resolution, and policy evaluation to `zasp-core`.
Zero-cost fast path (`not runtime.has_ingress_rules`) when no ingress lists are configured.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import RequestContext, bypass_hooks, is_bypassing_hooks
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.fail_open import get_fault_injector
from zasp_firewall.runtime import get_runtime

_ALLOW: dict[str, Any] = {"action": "allow"}
_CACHED_TS_SEC: int = -1
_CACHED_TS_ISO: str = "1970-01-01T00:00:00Z"


def _fast_utc_iso() -> str:
    global _CACHED_TS_SEC, _CACHED_TS_ISO
    sec = int(time.time())
    if sec != _CACHED_TS_SEC:
        _CACHED_TS_SEC = sec
        _CACHED_TS_ISO = datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _CACHED_TS_ISO


def check_ingress_access(
    ctx: RequestContext,
    sink_package: str,
    *,
    user_only: bool = False,
) -> dict[str, Any]:
    """Evaluate active ingress block lists via `zasp-core`; raises ONLY `FirewallBlockedError`."""
    runtime = get_runtime()
    if (
        not runtime.has_ingress_rules
        or runtime.is_kill_switched()
        or is_bypassing_hooks()
        or runtime.is_hook_disabled(sink_package)
    ):
        return _ALLOW

    engine = runtime.engine
    if engine is None or not hasattr(engine, "check_ingress_json"):
        return _ALLOW

    if user_only and not ctx.user_id:
        return _ALLOW

    started = time.perf_counter()
    try:
        with bypass_hooks():
            injector = get_fault_injector()
            if injector is not None:
                injector()

            req_obj: dict[str, Any] = {
                "sink_package": sink_package,
                "route": ctx.route,
                "method": ctx.method,
                "service": runtime.config.service,
                "event_id": str(uuid.uuid4()),
                "timestamp": _fast_utc_iso(),
            }
            if not user_only:
                if ctx.client_ip:
                    req_obj["client_ip"] = ctx.client_ip
                if ctx.forwarded_for:
                    req_obj["forwarded_for"] = ctx.forwarded_for
                if ctx.user_agent:
                    req_obj["user_agent"] = ctx.user_agent
            if ctx.user_id:
                req_obj["user_id"] = ctx.user_id

            req_meta = json.loads(ctx.to_request_json())
            if req_meta:
                req_obj["request"] = req_meta
            actor_json = ctx.to_actor_json()
            if actor_json:
                req_obj["actor"] = json.loads(actor_json)

            raw_verdict = engine.check_ingress_json(json.dumps(req_obj))
            verdict: dict[str, Any] = json.loads(raw_verdict)
    except FirewallBlockedError:
        raise
    except Exception as exc:
        runtime.internal_errors += 1
        runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
        log_safe(
            logging.WARNING,
            f"zasp-firewall fail-open on {sink_package}.ingress: {type(exc).__name__}",
            token=runtime.config.zasp_token,
        )
        return _ALLOW

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    runtime.record_hook_success(sink_package)

    action = str(verdict.get("action", "allow"))
    if action == "allow":
        return verdict

    rule_id = str(verdict.get("rule_id") or "ingress.blocked")
    runtime.stats.record_sink_check(
        sink_kind="ingress",
        checked=True,
        detected=action in {"block", "monitor"},
        blocked=action == "block",
        latency_us=elapsed_ms * 1000.0,
    )
    if action in {"block", "monitor"}:
        from zasp_firewall.ux import format_detection_line

        line = format_detection_line(
            action=action,
            rule_id=rule_id,
            method=ctx.method,
            route=ctx.route,
            request_id=ctx.request_id,
            agent_id=ctx.agent_id,
        )
        log_safe(logging.WARNING, line, token=runtime.config.zasp_token)
        runtime.notify_reporter()

    if action == "block":
        raise FirewallBlockedError(rule_id=rule_id, request_id=ctx.request_id)
    return verdict
