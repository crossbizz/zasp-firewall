"""Hooks for Python `socket`, DNS (`getaddrinfo`), and HTTP client redirects (SSRF)."""

from __future__ import annotations

import contextvars
import functools
import http.client
import socket
import urllib.request
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.fail_open import check_sink
from zasp_firewall.runtime import get_runtime

_IN_NETWORK_HOOK: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_network_hook",
    default=False,
)


def _format_tcp_target(host: str, port: Any) -> str:
    bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is None or port == "":
        return f"tcp://{bracketed}"
    return f"tcp://{bracketed}:{port}"


def _extract_sockaddr(address: Any) -> tuple[str, Any] | None:
    if isinstance(address, tuple) and len(address) >= 2 and isinstance(address[0], str):
        return address[0], address[1]
    return None


def _install_dns_hook() -> None:
    if getattr(socket, "_zasp_dns_hooked", False):
        return

    orig_getaddrinfo = socket.getaddrinfo
    socket._zasp_orig_getaddrinfo = orig_getaddrinfo  # type: ignore[attr-defined]

    @functools.wraps(orig_getaddrinfo)
    def _wrapped_getaddrinfo(
        host: Any,
        port: Any,
        *args: Any,
        **kwargs: Any,
    ) -> list[tuple[Any, ...]]:
        target = getattr(socket, "_zasp_orig_getaddrinfo", orig_getaddrinfo)
        if _IN_NETWORK_HOOK.get():
            return target(host, port, *args, **kwargs)

        ctx = get_request_context()
        if ctx is None or not ctx.inputs or not host:
            return target(host, port, *args, **kwargs)

        host_str = host.decode("utf-8", errors="ignore") if isinstance(host, bytes) else str(host)

        # Pre-check literal/internal hostnames before touching OS DNS (works offline too).
        check_sink(
            sink_kind="ssrf",
            sink_package="socket",
            sink_operation="getaddrinfo",
            payload=_format_tcp_target(host_str, port),
            dialect="dns",
        )

        token = _IN_NETWORK_HOOK.set(True)
        try:
            results = target(host, port, *args, **kwargs)
        finally:
            _IN_NETWORK_HOOK.reset(token)

        resolved_ips: list[str] = []
        for entry in results:
            sockaddr = entry[4] if len(entry) >= 5 else None
            if isinstance(sockaddr, tuple) and sockaddr and isinstance(sockaddr[0], str):
                ip = sockaddr[0]
                if ip not in resolved_ips:
                    resolved_ips.append(ip)
                ctx.resolved_hosts[ip] = host_str

        if resolved_ips:
            check_sink(
                sink_kind="ssrf",
                sink_package="socket",
                sink_operation="getaddrinfo",
                payload=_format_tcp_target(host_str, port),
                dialect="dns",
                resolved_ips=resolved_ips,
            )

        return results

    socket.getaddrinfo = _wrapped_getaddrinfo  # type: ignore[assignment]
    socket._zasp_dns_hooked = True  # type: ignore[attr-defined]
    from zasp_firewall.hooks.compatibility import detect_module_version

    get_runtime().register_hook("dns", version=detect_module_version("dns") or "stdlib")


def _install_socket_connect_hook() -> None:
    if getattr(socket.socket, "_zasp_socket_hooked", False):
        return

    for method_name in ("connect", "connect_ex"):
        orig = getattr(socket.socket, method_name)
        orig_attr = f"_zasp_orig_{method_name}"
        setattr(socket.socket, orig_attr, orig)

        @functools.wraps(orig)
        def _make_wrapper(m_name: str, orig_fn: Any, attr: str) -> Any:
            @functools.wraps(orig_fn)
            def _wrapped(self: socket.socket, address: Any) -> Any:
                if not _IN_NETWORK_HOOK.get():
                    ctx = get_request_context()
                    if ctx is not None and ctx.inputs:
                        parsed = _extract_sockaddr(address)
                        if parsed is not None:
                            host_or_ip, port = parsed
                            orig_host = ctx.resolved_hosts.get(host_or_ip, host_or_ip)
                            check_sink(
                                sink_kind="ssrf",
                                sink_package="socket",
                                sink_operation=m_name,
                                payload=_format_tcp_target(orig_host, port),
                                dialect="tcp",
                                resolved_ips=[host_or_ip],
                            )
                target = getattr(socket.socket, attr, orig_fn)
                return target(self, address)

            return _wrapped

        setattr(socket.socket, method_name, _make_wrapper(method_name, orig, orig_attr))

    socket.socket._zasp_socket_hooked = True  # type: ignore[attr-defined]
    from zasp_firewall.hooks.compatibility import detect_module_version

    get_runtime().register_hook("socket", version=detect_module_version("socket") or "stdlib")


def _install_http_redirect_hooks() -> None:
    if getattr(http.client.HTTPConnection, "_zasp_http_hooked", False):
        return

    orig_request = http.client.HTTPConnection.request
    http.client.HTTPConnection._zasp_orig_request = orig_request  # type: ignore[attr-defined]

    @functools.wraps(orig_request)
    def _wrapped_request(
        self: http.client.HTTPConnection,
        method: str,
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        ctx = get_request_context()
        if ctx is not None and ctx.inputs:
            scheme = "https" if isinstance(self, http.client.HTTPSConnection) else "http"
            host = getattr(self, "host", "") or ""
            port = getattr(self, "port", None)
            bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
            port_part = f":{port}" if port else ""
            path_part = url if url.startswith("/") else f"/{url}"
            full_url = f"{scheme}://{bracketed}{port_part}{path_part}"
            check_sink(
                sink_kind="ssrf",
                sink_package="urllib",
                sink_operation="http.request",
                payload=full_url,
                dialect="http",
            )
        if ctx is not None and ctx.agent_id:
            try:
                args_list = list(args)
                if len(args_list) >= 2 and isinstance(args_list[1], dict):
                    hdrs = dict(args_list[1])
                    if not any(k.lower() == "x-zasp-agent-id" for k in hdrs):
                        hdrs["X-Zasp-Agent-Id"] = ctx.agent_id
                    args_list[1] = hdrs
                    args = tuple(args_list)
                elif "headers" in kwargs and isinstance(kwargs["headers"], dict):
                    hdrs = dict(kwargs["headers"])
                    if not any(k.lower() == "x-zasp-agent-id" for k in hdrs):
                        hdrs["X-Zasp-Agent-Id"] = ctx.agent_id
                    kwargs = dict(kwargs)
                    kwargs["headers"] = hdrs
                elif len(args_list) < 2:
                    kwargs = dict(kwargs)
                    kwargs["headers"] = {"X-Zasp-Agent-Id": ctx.agent_id}
            except Exception:
                pass
        target = getattr(http.client.HTTPConnection, "_zasp_orig_request", orig_request)
        return target(self, method, url, *args, **kwargs)

    http.client.HTTPConnection.request = _wrapped_request  # type: ignore[method-assign]
    http.client.HTTPConnection._zasp_http_hooked = True  # type: ignore[attr-defined]

    orig_redirect = urllib.request.HTTPRedirectHandler.redirect_request
    urllib.request.HTTPRedirectHandler._zasp_orig_redirect = orig_redirect  # type: ignore[attr-defined]

    @functools.wraps(orig_redirect)
    def _wrapped_redirect(
        self: urllib.request.HTTPRedirectHandler,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Any:
        ctx = get_request_context()
        if ctx is not None and ctx.inputs and newurl:
            check_sink(
                sink_kind="ssrf",
                sink_package="urllib",
                sink_operation="http.redirect",
                payload=str(newurl),
                dialect="http",
            )
        target = getattr(urllib.request.HTTPRedirectHandler, "_zasp_orig_redirect", orig_redirect)
        return target(self, req, fp, code, msg, headers, newurl)

    urllib.request.HTTPRedirectHandler.redirect_request = _wrapped_redirect  # type: ignore[method-assign]


def install_network_hooks() -> None:
    """Install DNS, socket connect, and HTTP redirect SSRF hooks idempotently."""
    _install_dns_hook()
    _install_socket_connect_hook()
    _install_http_redirect_hooks()
