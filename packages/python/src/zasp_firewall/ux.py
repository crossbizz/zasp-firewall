"""Developer-facing UX formatting, callsite capture, and blocked HTTP response resolution."""

from __future__ import annotations

import os
import sys
import urllib.parse
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

DEFAULT_BLOCK_ERROR = "request_blocked"
DEFAULT_RATE_LIMIT_ERROR = "rate_limited"
AGENT_ID_HEADER = "X-Zasp-Agent-Id"

_ACTION_LABELS: dict[str, str] = {
    "block": "BLOCKED",
    "monitor": "MONITORED",
    "redact": "REDACTED",
}


def format_zasp_destination(zasp_url: str | None, zasp_token: str | None) -> str:
    """Format Zasp destination for start-up banner (`host[:port]` ONLY, never credentials/token)."""
    if not (zasp_url and zasp_token):
        return "not configured (findings in this log)"
    raw = zasp_url.strip()
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        if parsed.hostname:
            host = (
                f"[{parsed.hostname}]"
                if ":" in parsed.hostname and not parsed.hostname.startswith("[")
                else parsed.hostname
            )
            return f"{host}:{parsed.port}" if parsed.port is not None else host
    except Exception:
        pass
    return "configured"


def format_startup_line(
    *,
    version: str,
    mode: str,
    hooks: Sequence[str],
    zasp_url: str | None = None,
    zasp_token: str | None = None,
    unsupported: Sequence[str] = (),
    bypassed: Sequence[str] = (),
) -> str:
    """Build the verbatim one-line start-up banner per `docs/implementation-plan.md` §2.4."""
    hooks_str = ", ".join(hooks) if hooks else "none"
    extras: list[str] = []
    if unsupported:
        extras.append(f"unsupported: {', '.join(unsupported)}")
    if bypassed:
        extras.append(f"bypassed: {', '.join(bypassed)}")
    extra_str = f" · {' · '.join(extras)}" if extras else ""
    dest = format_zasp_destination(zasp_url, zasp_token)
    return (
        f"zasp-firewall {version} active · mode={mode} · "
        f"hooks: {hooks_str}{extra_str} · zasp: {dest}"
    )


def format_detection_line(
    *,
    action: str,
    rule_id: str,
    method: str | None = None,
    route: str | None = None,
    input_source: str | None = None,
    callsite: str | None = None,
    request_id: str | None = None,
    agent_id: str | None = None,
) -> str:
    """Build the verbatim one-line detection log (never containing raw payload or token)."""
    label = _ACTION_LABELS.get(action.lower(), action.upper())
    parts: list[str] = [f"zasp-firewall {label} {rule_id}"]

    route_desc = f"{(method or '').strip()} {(route or '').strip()}".strip()
    if route_desc:
        parts.append(route_desc)

    if input_source:
        parts.append(f"input {input_source}")

    if callsite:
        parts.append(callsite)

    if request_id:
        parts.append(request_id)

    if agent_id:
        parts.append(f"agent {agent_id}")

    return " · ".join(parts)


def capture_app_callsite() -> str | None:
    """Return concise `<file>:<line>` for the nearest application frame outside `zasp_firewall`."""
    try:
        frame = sys._getframe(1)
    except (AttributeError, ValueError):
        return None

    cwd = os.getcwd()
    depth = 0
    while frame is not None and depth < 48:
        depth += 1
        code = frame.f_code
        filename = code.co_filename or ""
        norm = filename.replace("\\", "/")
        is_internal = (
            not filename
            or filename.startswith("<")
            or "/zasp_firewall/" in norm
            or norm.endswith("/zasp_firewall")
            or "/importlib/" in norm
            or "/logging/" in norm
            or "/site-packages/" in norm
            or "/lib/python" in norm
        )
        if not is_internal:
            lineno = frame.f_lineno
            try:
                rel = os.path.relpath(filename, cwd).replace("\\", "/")
                display = rel if not rel.startswith("..") else Path(filename).name
            except ValueError:
                display = Path(filename).name
            return f"{display}:{lineno}"
        frame = frame.f_back
    return None


def resolve_blocked_response(
    *,
    request_id: str,
    route: str,
    method: str,
    handler: Callable[[dict[str, Any]], Any] | None,
    default_status: int = 403,
    retry_after: int | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    """Resolve `(status, body_dict, headers)` honoring `on_block`, failing open to 403/429."""
    status = int(default_status)
    default_err = DEFAULT_RATE_LIMIT_ERROR if status == 429 else DEFAULT_BLOCK_ERROR
    body_obj: dict[str, Any] = {"error": default_err, "request_id": request_id}
    headers: dict[str, str] = {}
    if retry_after is not None:
        headers["Retry-After"] = str(max(1, int(retry_after)))

    if handler is None:
        return status, body_obj, headers

    try:
        custom = handler({"request_id": request_id, "route": route, "method": method})
        if isinstance(custom, dict):
            if "body" in custom and ("status" in custom or "headers" in custom):
                if isinstance(custom.get("status"), int):
                    status = int(custom["status"])
                if isinstance(custom.get("body"), dict):
                    body_obj = dict(custom["body"])
                if isinstance(custom.get("headers"), dict):
                    headers.update({str(k): str(v) for k, v in custom["headers"].items()})
            else:
                body_obj = dict(custom)
        elif isinstance(custom, tuple) and len(custom) in {2, 3}:
            status = int(custom[0])
            if isinstance(custom[1], dict):
                body_obj = dict(custom[1])
            if len(custom) == 3 and isinstance(custom[2], dict):
                headers.update({str(k): str(v) for k, v in custom[2].items()})
    except Exception:
        fallback_headers = (
            {"Retry-After": str(max(1, int(retry_after)))} if retry_after is not None else {}
        )
        return default_status, {"error": default_err, "request_id": request_id}, fallback_headers

    return status, body_obj, headers
