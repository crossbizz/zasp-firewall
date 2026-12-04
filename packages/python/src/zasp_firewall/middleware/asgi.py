"""Pure ASGI 3.0 middleware capturing request inputs and translating blocks to HTTP 403."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Awaitable, Callable
from typing import Any

from zasp_firewall.context import (
    RequestContext,
    get_request_context,
    reset_request_context,
    set_request_context,
)
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.ingress import check_ingress_access
from zasp_firewall.runtime import get_runtime

ASGIApp = Callable[
    [dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]
]

MAX_BUFFERED_BODY_BYTES = 256 * 1024


class ZaspASGIFirewallMiddleware:
    """ASGI 3.0 middleware compatible with FastAPI, Starlette, and raw ASGI apps."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http" or get_request_context() is not None:
            await self.app(scope, receive, send)
            return

        ctx = _build_context_from_scope(scope)
        replay_receive = receive

        if ctx.method not in {"GET", "HEAD", "OPTIONS"}:
            try:
                body_chunks, content_type = await _buffer_request_body(scope, receive)
                if body_chunks is not None:
                    raw_body = b"".join(body_chunks)
                    _populate_body_inputs(ctx, content_type, raw_body)
                    replay_receive = _make_replay_receive(raw_body, receive)
            except Exception:
                # Fail open: if body inspection ever fails, pass original receive through untouched.
                replay_receive = receive

        response_started = False
        response_status = 0

        async def tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started, response_status
            if message.get("type") == "http.response.start":
                response_started = True
                response_status = int(message.get("status", 200))
            await send(message)

        runtime = get_runtime()
        runtime.stats.record_request()
        token = set_request_context(ctx)
        try:
            if runtime.has_ingress_rules or runtime.has_rate_limits:
                check_ingress_access(ctx, "fastapi")
            await self.app(scope, replay_receive, tracking_send)
        except FirewallBlockedError as exc:
            if response_started:
                return
            await _send_blocked_response(send, exc, ctx)
        finally:
            matched_route = scope.get("route")
            tmpl = getattr(matched_route, "path", None) if matched_route is not None else None
            if isinstance(tmpl, str) and tmpl:
                root_path = scope.get("root_path")
                full_tmpl = (
                    f"{root_path}{tmpl}" if isinstance(root_path, str) and root_path else tmpl
                )
                runtime.discovery.record_route(ctx.method, full_tmpl, is_template=True)
            elif 100 <= response_status < 404:
                runtime.discovery.record_route(ctx.method, ctx.route, is_template=False)
            reset_request_context(token)


def _build_context_from_scope(scope: dict[str, Any]) -> RequestContext:
    path = str(scope.get("path", ""))
    method = str(scope.get("method", "GET")).upper()
    client = scope.get("client")
    client_ip = str(client[0]) if isinstance(client, (list, tuple)) and client else None

    ctx = RequestContext(method=method, route=path, client_ip=client_ip)
    qs = scope.get("query_string", b"")
    if qs:
        ctx.add_query_string(qs if isinstance(qs, bytes) else bytes(qs))

    raw_headers = scope.get("headers") or []
    if isinstance(raw_headers, list):
        ctx.add_headers(raw_headers)

    path_params = scope.get("path_params")
    if isinstance(path_params, dict):
        for k, v in path_params.items():
            ctx.add_input("path", str(k), v)
    else:
        for idx, segment in enumerate(path.strip("/").split("/")):
            if segment:
                decoded = urllib.parse.unquote(segment) if "%" in segment else segment
                if decoded:
                    ctx.add_input("path", f"segment[{idx}]", decoded)
    return ctx


async def _buffer_request_body(
    scope: dict[str, Any],
    receive: Callable[[], Awaitable[dict[str, Any]]],
) -> tuple[list[bytes] | None, str]:
    method = str(scope.get("method", "GET")).upper()
    if method in {"GET", "HEAD", "OPTIONS"}:
        return None, ""

    content_type = ""
    for raw_k, raw_v in scope.get("headers") or []:
        if raw_k.decode("latin1").lower() == "content-type":
            content_type = raw_v.decode("latin1").lower()
            break

    if not ("json" in content_type or "x-www-form-urlencoded" in content_type):
        return None, content_type

    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            break
        chunk = bytes(message.get("body", b""))
        total += len(chunk)
        chunks.append(chunk)
        if total > MAX_BUFFERED_BODY_BYTES or not message.get("more_body", False):
            break
    return chunks, content_type


def _populate_body_inputs(ctx: RequestContext, content_type: str, raw_body: bytes) -> None:
    if "json" in content_type:
        ctx.add_json_body(raw_body)
    elif "x-www-form-urlencoded" in content_type:
        ctx.add_form_body(raw_body)


def _make_replay_receive(
    raw_body: bytes,
    original_receive: Callable[[], Awaitable[dict[str, Any]]],
) -> Callable[[], Awaitable[dict[str, Any]]]:
    delivered = False

    async def _replay() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return await original_receive()

    return _replay


async def _send_blocked_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    exc: FirewallBlockedError,
    ctx: RequestContext,
) -> None:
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
    body_bytes = json.dumps(body_obj).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body_bytes)).encode("ascii")),
    ]
    for hk, hv in extra_headers.items():
        lk = hk.lower()
        if lk not in {"content-type", "content-length"}:
            headers.append((lk.encode("latin1"), hv.encode("latin1")))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body_bytes, "more_body": False})
