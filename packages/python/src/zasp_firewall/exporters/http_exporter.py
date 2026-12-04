"""HTTP exporter adapter for Zasp firewall endpoints (`/api/v1/firewall/*`)."""

from __future__ import annotations

import gzip
import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.exporters.base import ExportResult

DEFAULT_TIMEOUT_S = 5.0
DEFAULT_MAX_BACKOFF_S = 30.0


def parse_retry_after(header_val: str | None, max_backoff_s: float) -> float | None:
    if not header_val:
        return None
    try:
        seconds = float(header_val.strip())
    except ValueError:
        return None
    return max(0.0, min(seconds, max_backoff_s))


def _env_only_proxies() -> dict[str, str]:
    """Read HTTP/HTTPS proxy settings from env only (avoids macOS `_scproxy` fork crashes)."""
    proxies: dict[str, str] = {}
    for scheme in ("http", "https"):
        val = os.environ.get(f"{scheme}_proxy") or os.environ.get(f"{scheme.upper()}_PROXY")
        if val:
            proxies[scheme] = val
    return proxies


class FirewallHttpExporter:
    """Ships gzipped `events.v1`, `heartbeat.v1`, and `inventory.v1` over HTTPS."""

    name = "firewall_http"

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_backoff_s: float = DEFAULT_MAX_BACKOFF_S,
        user_agent: str = "zasp-firewall-python/0.1.0",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout_s = timeout_s
        self._max_backoff_s = max_backoff_s
        self._user_agent = user_agent

    def export_events(self, batch: dict[str, Any]) -> ExportResult:
        return self._post_gzip_json("/api/v1/firewall/events", batch)

    def export_heartbeat(self, payload: dict[str, Any]) -> ExportResult:
        return self._post_gzip_json("/api/v1/firewall/heartbeat", payload)

    def export_inventory(self, payload: dict[str, Any]) -> ExportResult:
        return self._post_gzip_json("/api/v1/firewall/inventory", payload)

    def close(self) -> None:
        return None

    def _post_gzip_json(self, path: str, payload: dict[str, Any]) -> ExportResult:
        url = f"{self._base_url}{path}"
        raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        compressed = gzip.compress(raw_json)
        req = urllib.request.Request(
            url=url,
            data=compressed,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "User-Agent": self._user_agent,
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(_env_only_proxies()))
        try:
            with opener.open(req, timeout=self._timeout_s) as resp:
                if 200 <= resp.status < 300:
                    return ExportResult(status="ok", http_status=resp.status)
                return ExportResult(status="retry", http_status=resp.status)
        except urllib.error.HTTPError as err:
            code = err.code
            retry_after = parse_retry_after(
                err.headers.get("Retry-After") if err.headers else None,
                self._max_backoff_s,
            )
            log_safe(
                logging.WARNING,
                f"zasp-firewall reporter HTTP {code}",
                token=self._token,
            )
            if code == 429 or 500 <= code < 600:
                return ExportResult(
                    status="retry",
                    retry_after_s=retry_after,
                    http_status=code,
                    error=f"HTTP {code}",
                )
            return ExportResult(status="drop", http_status=code, error=f"HTTP {code}")
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            log_safe(
                logging.WARNING,
                f"zasp-firewall reporter transport error: {type(err).__name__}",
                token=self._token,
            )
            return ExportResult(status="retry", error=type(err).__name__)
