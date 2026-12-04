"""Background event reporter for zasp-firewall (drain, gzip, send, backoff)."""

from __future__ import annotations

import atexit
import gzip
import json
import logging
import os
import random
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import TYPE_CHECKING, Any

from zasp_firewall.config import log_safe

if TYPE_CHECKING:
    from zasp_firewall.runtime import FirewallRuntime

MAX_BATCH_EVENTS = 100
DEFAULT_FLUSH_INTERVAL_S = 1.0
DEFAULT_TIMEOUT_S = 5.0
DEFAULT_BASE_BACKOFF_S = 0.25
DEFAULT_MAX_BACKOFF_S = 30.0
DEFAULT_MAX_PENDING_BATCHES = 10


def _parse_retry_after(header_val: str | None, max_backoff_s: float) -> float | None:
    if not header_val:
        return None
    try:
        seconds = float(header_val.strip())
    except ValueError:
        return None
    return max(0.0, min(seconds, max_backoff_s))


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


class EventReporter:
    """Drains bounded event batches from the Rust core and ships them off-thread."""

    def __init__(
        self,
        runtime: FirewallRuntime,
        *,
        flush_interval_s: float | None = None,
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
        self._timeout_s = timeout_s
        self._base_backoff_s = base_backoff_s
        self._max_backoff_s = max_backoff_s
        self._pending: deque[dict[str, Any]] = deque(maxlen=max_pending_batches)
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._consecutive_failures = 0
        self._next_allowed_at = 0.0
        self._atexit_registered = False

        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    def _reset_after_fork(self) -> None:
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self._consecutive_failures = 0
        self._next_allowed_at = 0.0

    def is_configured(self) -> bool:
        cfg = self._runtime.config
        return bool(not cfg.disabled and cfg.zasp_url and cfg.zasp_token)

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
        self.stop(flush=False)

    def notify(self) -> None:
        """Non-blocking wake signal safe to call from the request hot path."""
        self._wake.set()

    def stop(self, *, flush: bool = False) -> None:
        if flush and self.is_configured():
            self.flush_once()
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.5)
        with self._lock:
            self._thread = None

    def flush_once(self) -> bool:
        """Drain available batches and attempt immediate delivery. Returns True if any sent."""
        if not self.is_configured():
            return False
        sent_any = False
        hit_retry = False
        while True:
            batch = self._next_batch()
            if batch is None:
                break
            status, retry_after = self._send_batch(batch)
            if status == "ok":
                self._consecutive_failures = 0
                self._next_allowed_at = 0.0
                sent_any = True
                continue
            if status == "retry":
                self._requeue_front(batch)
                delay = self._compute_backoff(retry_after)
                self._next_allowed_at = time.monotonic() + delay
                hit_retry = True
                break
            # Non-retryable 4xx error: drop batch and continue draining.
        if self._runtime.discovery.has_dirty_changes():
            if self.flush_inventory() and not hit_retry:
                sent_any = True
        return sent_any and not hit_retry

    def flush_inventory(self) -> bool:
        """Send a schema-valid `inventory.v1` payload to `/api/v1/firewall/inventory`."""
        if not self.is_configured():
            return False
        payload = self._runtime.build_inventory_payload()
        status, _ = self._post_gzip_json("/api/v1/firewall/inventory", payload)
        if status == "ok":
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
                    self.flush_once()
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
                # Drop oldest retry batch to preserve bounded memory.
                self._pending.pop()
            self._pending.appendleft(batch)

    def _compute_backoff(self, retry_after: float | None) -> float:
        self._consecutive_failures += 1
        if retry_after is not None:
            return retry_after
        exp = self._base_backoff_s * (2 ** (self._consecutive_failures - 1))
        capped = min(self._max_backoff_s, exp)
        return capped * random.uniform(0.75, 1.25)

    def _send_batch(self, batch: dict[str, Any]) -> tuple[str, float | None]:
        return self._post_gzip_json("/api/v1/firewall/events", batch)

    def _post_gzip_json(self, path: str, payload: dict[str, Any]) -> tuple[str, float | None]:
        cfg = self._runtime.config
        url = (cfg.zasp_url or "").rstrip("/") + path
        token = cfg.zasp_token or ""

        raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        compressed = gzip.compress(raw_json)
        req = urllib.request.Request(
            url=url,
            data=compressed,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "User-Agent": "zasp-firewall-python/0.1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                if 200 <= resp.status < 300:
                    return ("ok", None)
                return ("retry", None)
        except urllib.error.HTTPError as err:
            code = err.code
            retry_after = _parse_retry_after(
                err.headers.get("Retry-After") if err.headers else None,
                self._max_backoff_s,
            )
            log_safe(
                logging.WARNING,
                f"zasp-firewall reporter HTTP {code}",
                token=token,
            )
            if code == 429 or 500 <= code < 600:
                return ("retry", retry_after)
            return ("drop", None)
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            log_safe(
                logging.WARNING,
                f"zasp-firewall reporter transport error: {type(err).__name__}",
                token=token,
            )
            return ("retry", None)
