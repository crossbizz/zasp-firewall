"""PEP 3333 WSGI middleware capturing request inputs and returning HTTP 403 on block."""

from __future__ import annotations

import io
import json
import urllib.parse
from collections.abc import Callable, Iterable
from typing import Any

from zasp_firewall.context import (
    RequestContext,
    reset_request_context,
    set_request_context,
)
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.runtime import get_runtime

MAX_BUFFERED_BODY_BYTES = 256 * 1024

StartResponse = Callable[..., Any]
WSGIApp = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]


def build_blocked_response_parts(
    exc: FirewallBlockedError,
    ctx: RequestContext,
) -> tuple[int, bytes, dict[str, str]]:
    """Build `(status_code, json_bytes, extra_headers)` honoring `on_block`."""
    from zasp_firewall.ux import resolve_blocked_response

    request_id = exc.request_id or ctx.request_id
    status, body_obj, extra_headers = resolve_blocked_response(
        request_id=request_id,
        route=ctx.route,
        method=ctx.method,
        handler=get_runtime().block_handler,
        default_status=getattr(exc, "status_code", 403),
        retry_after=getattr(exc, "retry_after", None),
    )
    return status, json.dumps(body_obj).encode("utf-8"), extra_headers


def build_context_from_wsgi_environ(environ: dict[str, Any]) -> RequestContext:
    """Extract bounded request inputs from a WSGI `environ` dict, replaying `wsgi.input`."""
    method = str(environ.get("REQUEST_METHOD", "GET")).upper()
    path = str(environ.get("PATH_INFO", ""))
    client_ip = environ.get("REMOTE_ADDR")

    ctx = RequestContext(
        method=method,
        route=path,
        client_ip=str(client_ip) if client_ip else None,
    )

    query_str = str(environ.get("QUERY_STRING", ""))
    if query_str:
        ctx.add_query_string(query_str.encode("utf-8", errors="ignore"))

    raw_headers: list[tuple[bytes, bytes]] = []
    for key, val in environ.items():
        if key.startswith("HTTP_") and isinstance(val, str):
            header_name = key[5:].replace("_", "-").lower().encode("latin1")
            raw_headers.append((header_name, val.encode("latin1", errors="ignore")))
    if raw_headers:
        ctx.add_headers(raw_headers)

    for idx, segment in enumerate(path.strip("/").split("/")):
        decoded = urllib.parse.unquote(segment)
        if decoded:
            ctx.add_input("path", f"segment[{idx}]", decoded)

    if method not in {"GET", "HEAD", "OPTIONS"}:
        content_type = str(environ.get("CONTENT_TYPE", "")).lower()
        if "json" in content_type or "x-www-form-urlencoded" in content_type:
            stream = environ.get("wsgi.input")
            if stream is not None and hasattr(stream, "read"):
                try:
                    raw_len = environ.get("CONTENT_LENGTH")
                    limit = MAX_BUFFERED_BODY_BYTES
                    if raw_len and str(raw_len).isdigit():
                        limit = min(int(raw_len), MAX_BUFFERED_BODY_BYTES)
                    raw_body = bytes(stream.read(limit))
                    environ["wsgi.input"] = io.BytesIO(raw_body)
                    if "json" in content_type:
                        ctx.add_json_body(raw_body)
                    else:
                        ctx.add_form_body(raw_body)
                except Exception:
                    pass

    return ctx


class ZaspWSGIFirewallMiddleware:
    """Standard WSGI middleware compatible with Flask and any PEP 3333 server."""

    def __init__(self, app: WSGIApp) -> None:
        self.app = app

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        ctx = build_context_from_wsgi_environ(environ)
        response_started = False
        response_status = 0

        def _tracking_start_response(
            status: str,
            headers: list[tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            nonlocal response_started, response_status
            response_started = True
            try:
                response_status = int(str(status).split(" ", 1)[0])
            except Exception:
                response_status = 200
            return start_response(status, headers, exc_info)

        runtime = get_runtime()
        runtime.stats.record_request()
        token = set_request_context(ctx)
        try:
            if runtime.has_ingress_rules or runtime.has_rate_limits:
                from zasp_firewall.ingress import check_ingress_access

                check_ingress_access(ctx, "flask")
            return self.app(environ, _tracking_start_response)
        except FirewallBlockedError as exc:
            if response_started:
                return [b""]
            status_code, body_bytes, extra_headers = build_blocked_response_parts(exc, ctx)
            status_text = (
                "403 Forbidden"
                if status_code == 403
                else "429 Too Many Requests"
                if status_code == 429
                else str(status_code)
            )
            resp_headers = [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body_bytes))),
            ]
            for hk, hv in extra_headers.items():
                if hk.lower() not in {"content-type", "content-length"}:
                    resp_headers.append((hk, hv))
            start_response(status_text, resp_headers)
            return [body_bytes]
        finally:
            if not ctx._route_recorded and 100 <= response_status < 404:
                runtime.discovery.record_route(ctx.method, ctx.route, is_template=False)
            reset_request_context(token)
