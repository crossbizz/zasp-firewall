"""Background event, heartbeat, and inventory reporter delegating to `Exporter` adapters."""

from __future__ import annotations

import atexit
import logging
import os
import random
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from zasp_firewall.config import log_safe
from zasp_firewall.exporters import Exporter

if TYPE_CHECKING:
    from zasp_firewall.runtime import FirewallRuntime

MAX_BATCH_EVENTS = 100
DEFAULT_FLUSH_INTERVAL_S = 1.0
DEFAULT_TIMEOUT_S = 5.0
DEFAULT_BASE_BACKOFF_S = 0.25
DEFAULT_MAX_BACKOFF_S = 30.0
DEFAULT_MAX_PENDING_BATCHES = 10
DEFAULT_SHUTDOWN_TIMEOUT_S = 0.5


def _env_flush_interval_s(default_s: float) -> float:
    raw = os.environ.get("ZASP_FLUSH_INTERVAL_MS", "").strip()
    if not raw:
        return default_s
    try:
        ms = float(raw)
        if ms > 0:
            return max(0.02, min(ms / 1000.0, 60.0))
    except ValueError:
        pass
    return default_s


def _env_heartbeat_interval_s(default_s: float) -> float:
    raw = os.environ.get("ZASP_HEARTBEAT_INTERVAL_MS", "").strip()
    if not raw:
        return default_s
    try:
        ms = float(raw)
        if ms > 0:
            return max(0.05, min(ms / 1000.0, 3600.0))
    except ValueError:
        pass
    return default_s


class EventReporter:
    """Drains bounded event batches and ships events/heartbeat/inventory via active `Exporter`."""

    def __init__(
        self,
        runtime: FirewallRuntime,
        *,
        flush_interval_s: float | None = None,
        heartbeat_interval_s: float | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        base_backoff_s: float = DEFAULT_BASE_BACKOFF_S,
        max_backoff_s: float = DEFAULT_MAX_BACKOFF_S,
        max_pending_batches: int = DEFAULT_MAX_PENDING_BATCHES,
    ) -> None:
        self._runtime = runtime
        self._flush_interval_s = (
            flush_interval_s
            if flush_interval_s is not None
            else _env_flush_interval_s(DEFAULT_FLUSH_INTERVAL_S)
        )
        self._heartbeat_interval_override_s = heartbeat_interval_s
        self._timeout_s = timeout_s
        self._base_backoff_s = base_backoff_s
        self._max_backoff_s = max_backoff_s
        self._pending: deque[dict[str, Any]] = deque(maxlen=max_pending_batches)
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._io_lock_held_for_fork = False
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._consecutive_failures = 0
        self._next_allowed_at = 0.0
        self._last_heartbeat_at = 0.0
        self._dropped_events = 0
        self._atexit_registered = False

        if hasattr(os, "register_at_fork"):
            os.register_at_fork(
                before=self._before_fork,
                after_in_parent=self._after_fork_parent,
                after_in_child=self._reset_after_fork,
            )

    def _before_fork(self) -> None:
        # Avoid forking mid-syscall/DNS lookup in the reporter thread (macOS fork safety).
        self._io_lock_held_for_fork = self._io_lock.acquire(timeout=0.25)

    def _after_fork_parent(self) -> None:
        if self._io_lock_held_for_fork:
            self._io_lock_held_for_fork = False
            try:
                self._io_lock.release()
            except RuntimeError:
                pass

    def _reset_after_fork(self) -> None:
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._io_lock_held_for_fork = False
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self._consecutive_failures = 0
        self._next_allowed_at = 0.0
        self._last_heartbeat_at = 0.0

    @property
    def dropped_events(self) -> int:
        return self._dropped_events

    def _active_exporter(self, *, timeout_s: float | None = None) -> Exporter | None:
        effective_timeout = self._timeout_s if timeout_s is None else max(0.05, timeout_s)
        return self._runtime.get_exporter(timeout_s=effective_timeout)

    def is_configured(self) -> bool:
        return self._active_exporter() is not None

    def _effective_heartbeat_interval_s(self) -> float:
        if self._heartbeat_interval_override_s is not None:
            return max(0.05, self._heartbeat_interval_override_s)
        return _env_heartbeat_interval_s(float(max(5, self._runtime.heartbeat_seconds)))

    def start(self) -> None:
        if not self.is_configured():
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="zasp-firewall-reporter",
                daemon=True,
            )
            self._thread.start()
            if not self._atexit_registered:
                atexit.register(self._atexit_stop)
                self._atexit_registered = True

    def _atexit_stop(self) -> None:
        self.stop(flush=True, timeout_s=DEFAULT_SHUTDOWN_TIMEOUT_S)

    def notify(self) -> None:
        """Non-blocking wake signal safe to call from the request hot path."""
        self._wake.set()

    def stop(
        self,
        *,
        flush: bool = False,
        timeout_s: float = DEFAULT_SHUTDOWN_TIMEOUT_S,
    ) -> None:
        budget_s = max(0.02, min(float(timeout_s), 30.0))
        # Reserve a small scheduling margin so shutdown(timeout_ms=500) finishes
        # strictly within the caller's wall-clock budget even under CI CPU load.
        margin_s = min(0.07, budget_s * 0.2)
        deadline = time.monotonic() + max(0.02, budget_s - margin_s)
        self._stop.set()
        self._wake.set()

        # First let any in-flight background flush finish shipping already-drained batches.
        thread = self._thread
        remaining = max(0.0, deadline - time.monotonic())
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
            and remaining > 0.0
        ):
            thread.join(timeout=remaining)

        if flush and self.is_configured():
            flush_budget = max(0.0, deadline - time.monotonic() - 0.01)
            if flush_budget >= 0.02:
                flush_thread = threading.Thread(
                    target=self._safe_flush_for_shutdown,
                    args=(flush_budget,),
                    name="zasp-firewall-shutdown-flush",
                    daemon=True,
                )
                flush_thread.start()
                flush_thread.join(timeout=flush_budget)

        with self._lock:
            self._thread = None

    def _safe_flush_for_shutdown(self, timeout_s: float) -> None:
        try:
            self.flush_once(timeout_s=timeout_s)
        except Exception:
            return

    def flush_once(self, *, timeout_s: float | None = None) -> bool:
        """Drain available batches and ship via active exporter."""
        exporter = self._active_exporter(timeout_s=timeout_s)
        if exporter is None:
            return False
        sent_any = False
        hit_retry = False
        while True:
            batch = self._next_batch()
            if batch is None:
                break
            res = exporter.export_events(batch)
            if res.status == "ok":
                self._consecutive_failures = 0
                self._next_allowed_at = 0.0
                sent_any = True
                continue
            if res.status == "retry":
                self._requeue_front(batch)
                delay = self._compute_backoff(res.retry_after_s)
                self._next_allowed_at = time.monotonic() + delay
                hit_retry = True
                break
            # Non-retryable 4xx error: count dropped events and continue draining.
            events_list = batch.get("events")
            if isinstance(events_list, list):
                self._dropped_events += len(events_list)
        if self._runtime.discovery.has_dirty_changes():
            if self.flush_inventory() and not hit_retry:
                sent_any = True
        return sent_any and not hit_retry

    def flush_heartbeat(self) -> bool:
        """Build and export a schema-valid `heartbeat.v1` payload via active exporter."""
        exporter = self._active_exporter()
        if exporter is None:
            return False
        payload = self._runtime.build_heartbeat_payload()
        res = exporter.export_heartbeat(payload)
        if res.status == "ok":
            self._last_heartbeat_at = time.monotonic()
            return True
        return False

    def flush_inventory(self) -> bool:
        """Build and export a schema-valid `inventory.v1` payload via active exporter."""
        exporter = self._active_exporter()
        if exporter is None:
            return False
        payload = self._runtime.build_inventory_payload()
        res = exporter.export_inventory(payload)
        if res.status == "ok":
            self._runtime.discovery.mark_flushed()
            return True
        return False

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            now = time.monotonic()
            if now < self._next_allowed_at:
                wait_s = min(self._next_allowed_at - now, self._flush_interval_s)
                self._stop.wait(timeout=max(0.01, wait_s))
                continue

            if self.is_configured():
                try:
                    with self._io_lock:
                        self.flush_once()
                        hb_interval = self._effective_heartbeat_interval_s()
                        if self._last_heartbeat_at == 0.0 or (
                            time.monotonic() - self._last_heartbeat_at >= hb_interval
                        ):
                            self.flush_heartbeat()
                except Exception as exc:
                    self._runtime.internal_errors += 1
                    log_safe(
                        logging.WARNING,
                        f"zasp-firewall reporter error: {type(exc).__name__}",
                        token=self._runtime.config.zasp_token,
                    )

            self._wake.clear()
            if self._stop.is_set():
                break
            self._wake.wait(timeout=self._flush_interval_s)

    def _next_batch(self) -> dict[str, Any] | None:
        with self._lock:
            if self._pending:
                return self._pending.popleft()
        batch = self._runtime.drain_event_batch(MAX_BATCH_EVENTS)
        if not batch.get("events"):
            return None
        return batch

    def _requeue_front(self, batch: dict[str, Any]) -> None:
        with self._lock:
            if len(self._pending) == self._pending.maxlen:
                evicted = self._pending.pop()
                ev_list = evicted.get("events")
                if isinstance(ev_list, list):
                    self._dropped_events += len(ev_list)
            self._pending.appendleft(batch)

    def _compute_backoff(self, retry_after: float | None) -> float:
        self._consecutive_failures += 1
        if retry_after is not None:
            return min(retry_after, self._max_backoff_s)
        exp = self._base_backoff_s * (2 ** (self._consecutive_failures - 1))
        capped = min(self._max_backoff_s, exp)
        return capped * random.uniform(0.75, 1.25)
