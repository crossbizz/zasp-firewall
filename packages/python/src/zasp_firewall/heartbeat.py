"""Heartbeat payload builder & sink statistics collector (`zasp.firewall.heartbeat/v1`)."""

from __future__ import annotations

import json
import os
import platform
import socket
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zasp_firewall.runtime import FirewallRuntime

AGENT_VERSION = "0.1.0"
MAX_LATENCY_SAMPLES_PER_SINK = 256
_KNOWN_SINK_KINDS = frozenset({"sql", "shell", "path", "ssrf", "llm", "mcp", "unknown"})


@dataclass(slots=True)
class _SinkBucket:
    calls: int = 0
    checked: int = 0
    detected: int = 0
    blocked: int = 0
    latencies: deque[float] = field(
        default_factory=lambda: deque(maxlen=MAX_LATENCY_SAMPLES_PER_SINK)
    )


def _iso_utc(ts: float | None = None) -> str:
    dt = (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        if ts is not None
        else datetime.now(timezone.utc)
    )
    return dt.isoformat().replace("+00:00", "Z")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(idx, len(sorted_vals) - 1))
    return round(sorted_vals[idx], 2)


class SinkStatsTracker:
    """Thread-safe, fork-safe rolling sink call/detection/latency statistics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at: float = time.time()
        self._window_start: float = self._started_at
        self._requests: int = 0
        self._sinks: dict[str, _SinkBucket] = {}

    def reset_lock_after_fork(self) -> None:
        self._lock = threading.Lock()

    def record_request(self) -> None:
        with self._lock:
            self._requests += 1

    def record_sink_check(
        self,
        *,
        sink_kind: str,
        checked: bool = True,
        detected: bool = False,
        blocked: bool = False,
        latency_us: float = 0.0,
    ) -> None:
        kind = (
            sink_kind
            if sink_kind in _KNOWN_SINK_KINDS
            else (sink_kind or "unknown").strip().lower()
        )
        with self._lock:
            bucket = self._sinks.get(kind)
            if bucket is None:
                bucket = _SinkBucket()
                self._sinks[kind] = bucket
            bucket.calls += 1
            if checked:
                bucket.checked += 1
            if detected:
                bucket.detected += 1
            if blocked:
                bucket.blocked += 1
            if latency_us >= 0.0:
                bucket.latencies.append(float(latency_us))

    def snapshot_and_advance_window(self) -> tuple[str, str, int, list[dict[str, Any]], float]:
        now = time.time()
        with self._lock:
            window_from = _iso_utc(self._window_start)
            window_to = _iso_utc(now)
            requests = self._requests
            uptime_s = max(0.0, now - self._started_at)
            sinks_out: list[dict[str, Any]] = []
            for kind in sorted(self._sinks.keys()):
                b = self._sinks[kind]
                lats = sorted(b.latencies)
                sinks_out.append(
                    {
                        "kind": kind,
                        "calls": b.calls,
                        "checked": b.checked,
                        "detected": b.detected,
                        "blocked": b.blocked,
                        "check_latency_us": {
                            "p50": _percentile(lats, 50.0),
                            "p99": _percentile(lats, 99.0),
                            "max": round(lats[-1], 2) if lats else 0.0,
                        },
                    }
                )
            self._window_start = now
        return window_from, window_to, requests, sinks_out, round(uptime_s, 3)


def _core_version() -> str:
    try:
        from zasp_firewall import _core

        return str(_core.core_version())
    except Exception:
        return AGENT_VERSION


def _safe_hostname() -> str | None:
    try:
        name = socket.gethostname().strip()
        return name or None
    except OSError:
        return None


def _effective_rules_summary(runtime: FirewallRuntime) -> dict[str, str]:
    eng = runtime.engine
    if eng is None:
        return {}
    try:
        parsed = json.loads(eng.config_json())
    except Exception:
        return {}
    rules = parsed.get("rules")
    if not isinstance(rules, dict):
        return {}
    summary: dict[str, str] = {}
    for rule_id, rule_cfg in sorted(rules.items()):
        if isinstance(rule_cfg, dict) and isinstance(rule_cfg.get("mode"), str):
            summary[str(rule_id)] = str(rule_cfg["mode"])
    return summary


def build_heartbeat_payload(runtime: FirewallRuntime) -> dict[str, Any]:
    """Build a schema-valid `zasp.firewall.heartbeat/v1` payload."""
    window_from, window_to, requests, sinks, uptime_s = runtime.stats.snapshot_and_advance_window()
    mode = "off" if runtime.is_kill_switched() else runtime.effective_mode
    if mode not in {"block", "monitor", "off"}:
        mode = "block"

    hooks_out: list[dict[str, Any]] = []
    for entry in runtime.get_hook_statuses():
        item: dict[str, Any] = {
            "package": str(entry["package"]),
            "version": str(entry.get("version", "")),
            "state": str(entry["state"]),
        }
        if entry.get("supported_range"):
            item["supported_range"] = str(entry["supported_range"])
        if entry.get("reason"):
            item["reason"] = str(entry["reason"])
        hooks_out.append(item)

    policy_meta: dict[str, Any] = {
        "source": runtime.policy_source,
        "hash": runtime.policy_hash or None,
        "reload_count": runtime.policy_reload_count,
        "error_count": runtime.policy_error_count,
        "last_error": runtime.policy_last_error,
        "rules": _effective_rules_summary(runtime),
    }

    return {
        "schema": "zasp.firewall.heartbeat/v1",
        "instance_id": runtime.instance_id,
        "service": runtime.config.service,
        "agent": {
            "language": "python",
            "version": AGENT_VERSION,
            "core_version": _core_version(),
        },
        "runtime": {
            "name": "cpython",
            "version": platform.python_version(),
            "os": sys.platform,
            "arch": platform.machine() or "unknown",
        },
        "host": {
            "hostname": _safe_hostname(),
            "container_id": os.environ.get("CONTAINER_ID") or None,
            "k8s_pod": os.environ.get("POD_NAME") or os.environ.get("K8S_POD_NAME") or None,
            "k8s_namespace": os.environ.get("POD_NAMESPACE")
            or os.environ.get("K8S_NAMESPACE")
            or None,
        },
        "config_etag": runtime.config_etag
        or (runtime.policy_hash[:16] if runtime.policy_hash else None),
        "mode": mode,
        "uptime_seconds": uptime_s,
        "policy": policy_meta,
        "hooks": hooks_out,
        "window": {
            "from": window_from,
            "to": window_to,
        },
        "stats": {
            "requests": requests,
            "sinks": sinks,
            "events_dropped": runtime.total_dropped_events(),
            "internal_errors": runtime.internal_errors,
            "checks_timed_out": runtime.checks_timed_out,
        },
    }
