"""Django middleware and request-context helpers translating blocks to HTTP 403."""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from typing import Any

from zasp_firewall.context import (
    RequestContext,
    get_request_context,
    reset_request_context,
    set_request_context,
)
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.middleware.wsgi import build_blocked_response_parts


def build_context_from_django_request(request: Any) -> RequestContext:
    """Populate a bounded `RequestContext` from a Django `HttpRequest`."""
    method = str(getattr(request, "method", "GET") or "GET").upper()
    path = str(getattr(request, "path", "") or "")
    meta = getattr(request, "META", {}) or {}
    client_ip = meta.get("REMOTE_ADDR")

    ctx = RequestContext(
        method=method,
        route=path,
        client_ip=str(client_ip) if client_ip else None,
    )

    try:
        for key, values in request.GET.lists():
            for val in values:
                ctx.add_input("query", str(key), val)
    except Exception:
        query_str = str(meta.get("QUERY_STRING", ""))
        if query_str:
            ctx.add_query_string(query_str.encode("utf-8", errors="ignore"))

    raw_headers: list[tuple[bytes, bytes]] = []
    for key, val in meta.items():
        if isinstance(key, str) and key.startswith("HTTP_") and isinstance(val, str):
            raw_headers.append(
                (key[5:].replace("_", "-").lower().encode("latin1"), val.encode("latin1", "ignore"))
            )
    if raw_headers:
        ctx.add_headers(raw_headers)

    for idx, segment in enumerate(path.strip("/").split("/")):
        decoded = urllib.parse.unquote(segment)
        if decoded:
            ctx.add_input("path", f"segment[{idx}]", decoded)

    content_type = str(getattr(request, "content_type", "") or meta.get("CONTENT_TYPE", "")).lower()
    if method not in {"GET", "HEAD", "OPTIONS"}:
        try:
            body = bytes(getattr(request, "body", b"") or b"")
            if body:
                if "json" in content_type:
                    ctx.add_json_body(body)
                elif "x-www-form-urlencoded" in content_type:
                    ctx.add_form_body(body)
        except Exception:
            pass

    user = getattr(request, "user", None)
    if user is not None and getattr(user, "is_authenticated", False):
        uid = getattr(user, "pk", None) or getattr(user, "id", None)
        if uid is not None:
            ctx.user_id = str(uid)

    return ctx


def make_django_blocked_response(exc: FirewallBlockedError, ctx: RequestContext | None) -> Any:
    """Create a Django `HttpResponse` with JSON 403 payload (never leaking `rule_id`)."""
    from django.http import HttpResponse

    active_ctx = ctx or get_request_context() or RequestContext()
    status_code, body_bytes, extra_headers = build_blocked_response_parts(exc, active_ctx)
    response = HttpResponse(body_bytes, status=status_code, content_type="application/json")
    for hk, hv in extra_headers.items():
        if hk.lower() not in {"content-type", "content-length"}:
            response[hk] = hv
    return response


def record_django_route(request: Any, response: Any, ctx: RequestContext) -> None:
    """Record the matched Django route template (or normalized path on non-404)."""
    from zasp_firewall.runtime import get_runtime

    discovery = get_runtime().discovery
    rm = getattr(request, "resolver_match", None)
    rm_route = getattr(rm, "route", None) if rm is not None else None
    if isinstance(rm_route, str) and rm_route:
        tmpl = rm_route if rm_route.startswith("/") else f"/{rm_route}"
        discovery.record_route(ctx.method, tmpl, is_template=True)
        return
    status_code = getattr(response, "status_code", 0)
    if isinstance(status_code, int) and 100 <= status_code < 404:
        discovery.record_route(ctx.method, ctx.route, is_template=False)


class ZaspDjangoFirewallMiddleware:
    """Explicit Django middleware (also invoked automatically via `django_hook`)."""

    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        self.get_response = get_response

    def __call__(self, request: Any) -> Any:
        existing = get_request_context()
        if existing is not None:
            return self.get_response(request)

        ctx = build_context_from_django_request(request)
        from zasp_firewall.runtime import get_runtime

        runtime = get_runtime()
        runtime.stats.record_request()
        token = set_request_context(ctx)
        response: Any = None
        try:
            if runtime.has_ingress_rules or runtime.has_rate_limits:
                from zasp_firewall.ingress import check_ingress_access

                check_ingress_access(ctx, "django")
            response = self.get_response(request)
            return response
        except FirewallBlockedError as exc:
            return make_django_blocked_response(exc, ctx)
        finally:
            record_django_route(request, response, ctx)
            reset_request_context(token)

    def process_exception(self, request: Any, exception: Exception) -> Any:
        _ = request
        if isinstance(exception, FirewallBlockedError):
            return make_django_blocked_response(exception, get_request_context())
        return None
