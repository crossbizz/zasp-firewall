"""Policy synchronization and watcher lifecycle helpers for `FirewallRuntime`."""

from __future__ import annotations

import logging
from typing import Any

from zasp_firewall.config import log_safe


def sync_runtime_from_config_dict(runtime: Any, parsed: dict[str, Any]) -> None:
    """Derive fast-path runtime flags from a parsed `config.v1` JSON object."""
    enabled = bool(parsed.get("enabled", True))
    kill_switch = bool(parsed.get("kill_switch", False))
    default_mode = str(parsed.get("default_mode", "block")).lower()
    rules = parsed.get("rules")
    any_rule_active = isinstance(rules, dict) and any(
        isinstance(r, dict) and str(r.get("mode", "")).lower() != "off" for r in rules.values()
    )
    all_rules_off = default_mode == "off" and not any_rule_active
    runtime._kill_switch_active = (
        runtime.config.disabled or (not enabled) or kill_switch or all_rules_off
    )
    if runtime._kill_switch_active:
        runtime.effective_mode = "off"
    elif default_mode in {"block", "monitor", "off"}:
        runtime.effective_mode = default_mode
    else:
        runtime.effective_mode = "block"
    if isinstance(parsed.get("check_deadline_ms"), (int, float)):
        runtime._check_deadline_ms = max(0.0, float(parsed["check_deadline_ms"]))
    reporting = parsed.get("reporting")
    if isinstance(reporting, dict):
        hb = reporting.get("heartbeat_seconds")
        if isinstance(hb, int) and hb >= 5:
            runtime.heartbeat_seconds = hb
        fp = reporting.get("file_path")
        runtime.reporting_file_path = (
            str(fp) if isinstance(fp, str) and fp.strip() else runtime.config.log_file
        )
    eng = runtime._engine
    runtime.has_ingress_rules = bool(
        eng is not None and hasattr(eng, "has_ingress_rules") and eng.has_ingress_rules()
    )
    runtime.has_rate_limits = bool(
        eng is not None and hasattr(eng, "has_rate_limits") and eng.has_rate_limits()
    )
    runtime.has_tenant_idor_rules = bool(
        eng is not None and hasattr(eng, "has_tenant_idor_rules") and eng.has_tenant_idor_rules()
    )


def record_runtime_policy_error(runtime: Any, message: str, *, source: str = "policy") -> None:
    runtime.policy_last_error = message
    runtime.policy_error_count += 1
    log_safe(
        logging.WARNING,
        f"zasp-firewall rejected invalid policy ({source}): {message}; keeping previous policy",
        token=runtime.config.zasp_token,
    )


def start_runtime_policy_watcher(runtime: Any) -> None:
    from zasp_firewall.policy_watcher import (
        PolicyWatcher,
        resolve_policy_file_path,
        sha256_text,
    )

    policy_path = resolve_policy_file_path(runtime.config)
    if policy_path is None:
        return
    with runtime._lock:
        if runtime._policy_watcher is not None and runtime._policy_watcher.path == policy_path:
            watcher = runtime._policy_watcher
        else:
            if runtime._policy_watcher is not None:
                runtime._policy_watcher.stop()
            watcher = PolicyWatcher(runtime, policy_path)
            if policy_path.is_file():
                try:
                    watcher.seed_hash(sha256_text(policy_path.read_text(encoding="utf-8")))
                except OSError:
                    pass
            runtime._policy_watcher = watcher
    watcher.start()


def stop_runtime_policy_watcher(runtime: Any) -> None:
    with runtime._lock:
        watcher = runtime._policy_watcher
        runtime._policy_watcher = None
    if watcher is not None:
        watcher.stop()
