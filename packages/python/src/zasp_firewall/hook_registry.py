"""Hook registration, status reporting, and circuit-breaker coordination."""

from __future__ import annotations

import logging
from typing import Any

from zasp_firewall.config import log_safe


def record_hook_status(
    runtime: Any,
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
    with runtime._lock:
        runtime.hook_statuses[package] = entry
        if state == "active" and package not in runtime.active_hooks:
            runtime.active_hooks.append(package)


def get_hook_statuses(runtime: Any) -> list[dict[str, Any]]:
    """Return hook status entries suitable for heartbeat, inventory, and doctor reporting."""
    with runtime._lock:
        result = [dict(entry) for entry in runtime.hook_statuses.values()]
    for item in result:
        pkg = str(item["package"])
        if runtime.circuit_breaker.is_open(pkg):
            item["state"] = "disabled_errors"
        elif item["state"] == "disabled_errors":
            item["state"] = "active"
    return sorted(result, key=lambda x: str(x["package"]))


def record_hook_failure(runtime: Any, package: str, *, reason: str = "error") -> bool:
    """Record an internal error or timeout for `package`; trips breaker after threshold."""
    tripped = runtime.circuit_breaker.record_failure(package)
    if tripped:
        with runtime._lock:
            existing = runtime.hook_statuses.get(package)
            version = str(existing["version"]) if existing else "unknown"
            runtime.hook_statuses[package] = {
                "package": package,
                "version": version,
                "state": "disabled_errors",
                "reason": reason,
            }
        log_safe(
            logging.WARNING,
            f"zasp-firewall circuit breaker opened for hook '{package}' ({reason}); "
            "hook disabled, remaining hooks active",
            token=runtime.config.zasp_token,
        )
    return tripped


def reset_circuit_breaker(runtime: Any, package: str | None = None) -> None:
    runtime.circuit_breaker.reset(package)
    with runtime._lock:
        targets = [package] if package is not None else list(runtime.hook_statuses.keys())
        for pkg in targets:
            entry = runtime.hook_statuses.get(pkg)
            if entry and entry.get("state") == "disabled_errors":
                entry["state"] = "active"
                entry.pop("reason", None)
