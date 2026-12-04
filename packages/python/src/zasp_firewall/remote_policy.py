"""Opt-in background remote policy poller (`GET /api/v1/firewall/config` with ETag & 304)."""

from __future__ import annotations

import logging
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import bypass_hooks
from zasp_firewall.exporters.http_exporter import _env_only_proxies, parse_retry_after

if TYPE_CHECKING:
    from zasp_firewall.runtime import FirewallRuntime

DEFAULT_POLL_INTERVAL_S = 30.0
DEFAULT_POLL_TIMEOUT_S = 5.0
DEFAULT_MAX_BACKOFF_S = 60.0


@dataclass(frozen=True)
class RemotePollResult:
    """Outcome of a single `GET /api/v1/firewall/config` poll attempt."""

    status: str  # "applied" | "not_modified" | "error"
    http_status: int | None = None
    etag: str | None = None
    retry_after_s: float | None = None
    error: str | None = None


class RemotePolicyPoller:
    """Fork-safe, opt-in background poller for Zasp remote firewall configuration."""

    def __init__(
        self,
        runtime: FirewallRuntime,
        *,
        base_url: str,
        token: str,
        interval_s: float = DEFAULT_POLL_INTERVAL_S,
        timeout_s: float = DEFAULT_POLL_TIMEOUT_S,
        max_backoff_s: float = DEFAULT_MAX_BACKOFF_S,
    ) -> None:
        self._runtime = runtime
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._interval_s = max(0.02, float(interval_s))
        self._timeout_s = max(0.1, float(timeout_s))
        self._max_backoff_s = max(self._interval_s, float(max_backoff_s))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._etag: str | None = None
        self._consecutive_failures: int = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler(_env_only_proxies()))

    @property
    def etag(self) -> str | None:
        with self._lock:
            return self._etag

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            t = threading.Thread(
                target=self._run_loop,
                name="zasp-remote-policy-poller",
                daemon=True,
            )
            self._thread = t
            t.start()

    def stop(self, *, timeout_s: float = 1.0) -> None:
        self._stop_event.set()
        with self._lock:
            t = self._thread
            self._thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.05, timeout_s))

    def _next_delay_s(self, result: RemotePollResult) -> float:
        if result.status != "error":
            return self._interval_s
        if result.retry_after_s is not None:
            return max(0.05, min(result.retry_after_s, self._max_backoff_s))
        backoff = self._interval_s * (2 ** max(0, self._consecutive_failures - 1))
        return min(backoff, self._max_backoff_s)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            result = self.poll_once()
            delay_s = self._next_delay_s(result)
            if self._stop_event.wait(timeout=delay_s):
                break

    def poll_once(self) -> RemotePollResult:
        """Perform one synchronous conditional GET against `/api/v1/firewall/config`."""
        url = f"{self._base_url}/api/v1/firewall/config"
        with self._lock:
            current_etag = self._etag

        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": "zasp-firewall-python/0.1.0",
        }
        if current_etag:
            headers["If-None-Match"] = current_etag

        req = urllib.request.Request(url=url, headers=headers, method="GET")
        try:
            with bypass_hooks():
                with self._opener.open(req, timeout=self._timeout_s) as resp:
                    status = int(getattr(resp, "status", 200))
                    resp_etag = resp.headers.get("ETag") if resp.headers else None
                    body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if code == 304:
                hdr_etag = exc.headers.get("ETag") if exc.headers else None
                with self._lock:
                    if hdr_etag:
                        self._etag = hdr_etag
                    self._consecutive_failures = 0
                    active_etag = self._etag
                return RemotePollResult(status="not_modified", http_status=304, etag=active_etag)

            retry_after = parse_retry_after(
                exc.headers.get("Retry-After") if exc.headers else None,
                self._max_backoff_s,
            )
            return self._record_error(
                f"remote policy HTTP {code}",
                http_status=code,
                retry_after_s=retry_after,
            )
        except Exception as exc:
            return self._record_error(f"remote policy request failed: {exc}")

        if status == 304:
            with self._lock:
                if resp_etag:
                    self._etag = resp_etag
                self._consecutive_failures = 0
                active_etag = self._etag
            return RemotePollResult(status="not_modified", http_status=304, etag=active_etag)

        if status != 200:
            return self._record_error(f"remote policy unexpected HTTP {status}", http_status=status)

        applied = self._runtime.try_apply_remote_config_json(body, etag=resp_etag)
        if not applied:
            return self._record_error(
                self._runtime.policy_last_error or "invalid remote policy payload",
                http_status=200,
                log_warning=False,
            )

        with self._lock:
            self._etag = resp_etag
            self._consecutive_failures = 0
        return RemotePollResult(status="applied", http_status=200, etag=resp_etag)

    def _record_error(
        self,
        message: str,
        *,
        http_status: int | None = None,
        retry_after_s: float | None = None,
        log_warning: bool = True,
    ) -> RemotePollResult:
        with self._lock:
            self._consecutive_failures += 1
            active_etag = self._etag
        if log_warning:
            log_safe(
                logging.WARNING,
                f"zasp-firewall remote policy poll failed ({message}); keeping previous policy",
                token=self._token,
            )
        return RemotePollResult(
            status="error",
            http_status=http_status,
            etag=active_etag,
            retry_after_s=retry_after_s,
            error=message,
        )


def start_runtime_remote_policy_poller(runtime: Any) -> None:
    """Start background remote policy polling ONLY when explicitly opted in with URL + token."""
    cfg = runtime.config
    if cfg.disabled or not cfg.remote_policy_enabled or not cfg.zasp_url or not cfg.zasp_token:
        return
    with runtime._lock:
        if runtime._remote_policy_poller is not None:
            poller = runtime._remote_policy_poller
        else:
            poller = RemotePolicyPoller(
                runtime,
                base_url=cfg.zasp_url,
                token=cfg.zasp_token,
                interval_s=cfg.remote_policy_interval_s,
            )
            runtime._remote_policy_poller = poller
    poller.start()


def stop_runtime_remote_policy_poller(runtime: Any) -> None:
    with runtime._lock:
        poller = runtime._remote_policy_poller
        runtime._remote_policy_poller = None
    if poller is not None:
        poller.stop()
