"""Ingress access control & rate-limiting boundary delegating 100% of logic to `zasp-core`.

Zero-cost fast path (`not (runtime.has_ingress_rules or runtime.has_rate_limits)`) when neither
ingress access lists nor rate-limit rules are configured.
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


def _record_and_maybe_raise(
    verdict: dict[str, Any],
    ctx: RequestContext,
    elapsed_ms: float,
    *,
    default_rule: str,
    status_code: int = 403,
) -> dict[str, Any]:
    runtime = get_runtime()
    action = str(verdict.get("action", "allow"))
    if action == "allow":
        return verdict

    rule_id = str(verdict.get("rule_id") or default_rule)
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
        raw_retry = verdict.get("retry_after_secs")
        retry_after = int(raw_retry) if isinstance(raw_retry, (int, float)) else None
        raise FirewallBlockedError(
            rule_id=rule_id,
            request_id=ctx.request_id,
            status_code=status_code,
            retry_after=retry_after,
        )
    return verdict


def check_ingress_access(
    ctx: RequestContext,
    sink_package: str,
    *,
    user_only: bool = False,
) -> dict[str, Any]:
    """Evaluate active ingress block lists and rate limits via `zasp-core`; fails open on errors."""
    runtime = get_runtime()
    has_access = runtime.has_ingress_rules
    has_rl = runtime.has_rate_limits
    if (
        not (has_access or has_rl)
        or runtime.is_kill_switched()
        or is_bypassing_hooks()
        or runtime.is_hook_disabled(sink_package)
    ):
        return _ALLOW

    engine = runtime.engine
    if engine is None:
        return _ALLOW

    if user_only and not ctx.user_id:
        return _ALLOW

    started = time.perf_counter()
    access_verdict = _ALLOW
    rl_verdict = _ALLOW
    try:
        with bypass_hooks():
            injector = get_fault_injector()
            if injector is not None:
                injector()

            req_meta = json.loads(ctx.to_request_json())
            actor_json = ctx.to_actor_json()
            actor_meta = json.loads(actor_json) if actor_json else None
            ts_iso = _fast_utc_iso()

            if has_access and hasattr(engine, "check_ingress_json"):
                req_obj: dict[str, Any] = {
                    "sink_package": sink_package,
                    "route": ctx.route,
                    "method": ctx.method,
                    "service": runtime.config.service,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": ts_iso,
                    "now_ms": int(time.time() * 1000),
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
                if req_meta:
                    req_obj["request"] = req_meta
                if actor_meta:
                    req_obj["actor"] = actor_meta
                access_verdict = json.loads(engine.check_ingress_json(json.dumps(req_obj)))
                if access_verdict.get("action") == "block":
                    runtime.record_hook_success(sink_package)
                    return _record_and_maybe_raise(
                        access_verdict,
                        ctx,
                        (time.perf_counter() - started) * 1000.0,
                        default_rule="ingress.blocked",
                        status_code=403,
                    )

            if has_rl and hasattr(engine, "check_rate_limit_json"):
                rl_obj: dict[str, Any] = {
                    "route": ctx.route,
                    "method": ctx.method,
                    "now_ms": int(time.time() * 1000),
                    "user_only": user_only,
                    "sink_package": sink_package,
                    "service": runtime.config.service,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": ts_iso,
                }
                if not user_only:
                    if ctx.client_ip:
                        rl_obj["client_ip"] = ctx.client_ip
                    if ctx.forwarded_for:
                        rl_obj["forwarded_for"] = ctx.forwarded_for
                if ctx.user_id:
                    rl_obj["user_id"] = ctx.user_id
                if req_meta:
                    rl_obj["request"] = req_meta
                if actor_meta:
                    rl_obj["actor"] = actor_meta
                rl_verdict = json.loads(engine.check_rate_limit_json(json.dumps(rl_obj)))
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

    if access_verdict.get("action") != "allow":
        _record_and_maybe_raise(
            access_verdict, ctx, elapsed_ms, default_rule="ingress.blocked", status_code=403
        )
    if rl_verdict.get("action") != "allow":
        return _record_and_maybe_raise(
            rl_verdict, ctx, elapsed_ms, default_rule="ingress.rate_limit", status_code=429
        )
    return _ALLOW
