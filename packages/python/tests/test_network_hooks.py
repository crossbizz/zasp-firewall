"""Integration tests for Python socket, DNS, and HTTP redirect SSRF hooks."""

from __future__ import annotations

import http.server
import socket
import threading
import urllib.request
from typing import Any

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector


def _start_tcp_listener() -> tuple[socket.socket, int, list[bool], threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.5)
    port = int(srv.getsockname()[1])
    accepted: list[bool] = []

    def _accept_loop() -> None:
        try:
            conn, _ = srv.accept()
            accepted.append(True)
            conn.sendall(b"OK")
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    return srv, port, accepted, thread


def test_socket_blocks_user_controlled_loopback_connect_before_network() -> None:
    zasp_firewall.protect()
    srv, port, accepted, thread = _start_tcp_listener()
    try:
        ctx = RequestContext(
            request_id="req_sock_atk",
            method="POST",
            route="/fetch",
            inputs=[("body", "target", f"127.0.0.1:{port}")],
        )
        token = set_request_context(ctx)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
                sock.connect(("127.0.0.1", port))
            assert exc_info.value.rule_id == "ssrf"
            assert exc_info.value.request_id == "req_sock_atk"
        finally:
            sock.close()
            reset_request_context(token)
        assert accepted == []
    finally:
        srv.close()
        thread.join(timeout=1.0)


def test_socket_allows_benign_internal_sidecar_and_fails_open() -> None:
    zasp_firewall.protect()
    srv, port, accepted, thread = _start_tcp_listener()
    try:
        # User input is unrelated -> internal sidecar connection on 127.0.0.1 is ALLOWED
        ctx = RequestContext(
            request_id="req_sock_ok",
            method="GET",
            route="/orders",
            inputs=[("query", "order_id", "ord_9912")],
        )
        token = set_request_context(ctx)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.connect(("127.0.0.1", port))
            assert sock.recv(16) == b"OK"
        finally:
            sock.close()
            reset_request_context(token)
        assert accepted == [True]
    finally:
        srv.close()
        thread.join(timeout=1.0)

    # Fault injection on user-controlled loopback -> fails open and connects
    srv2, port2, accepted2, thread2 = _start_tcp_listener()
    try:
        ctx_fault = RequestContext(
            request_id="req_sock_fault",
            method="POST",
            route="/fetch",
            inputs=[("body", "target", f"127.0.0.1:{port2}")],
        )
        token = set_request_context(ctx_fault)
        set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("socket boom")))
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock2.connect(("127.0.0.1", port2))
            assert sock2.recv(16) == b"OK"
        finally:
            sock2.close()
            set_fault_injector(None)
            reset_request_context(token)
        assert accepted2 == [True]
    finally:
        srv2.close()
        thread2.join(timeout=1.0)


def test_dns_blocks_rebinding_to_private_ip_and_allows_public_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zasp_firewall.protect()

    def _fake_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        _ = (args, kwargs)
        if host == "rebind.attacker.example":
            addr = ("169.254.169.254", int(port or 80))
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", addr)]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))]

    monkeypatch.setattr(socket, "_zasp_orig_getaddrinfo", _fake_getaddrinfo, raising=False)

    ctx_atk = RequestContext(
        request_id="req_dns_atk",
        method="GET",
        route="/proxy",
        inputs=[("query", "url", "http://rebind.attacker.example/hook")],
    )
    token = set_request_context(ctx_atk)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            socket.getaddrinfo("rebind.attacker.example", 80)
        assert exc_info.value.rule_id == "ssrf"
    finally:
        reset_request_context(token)

    ctx_ok = RequestContext(
        request_id="req_dns_ok",
        method="GET",
        route="/proxy",
        inputs=[("query", "url", "https://example.com/webhook")],
    )
    token = set_request_context(ctx_ok)
    try:
        res = socket.getaddrinfo("example.com", 443)
        assert res[0][4][0] == "93.184.216.34"
    finally:
        reset_request_context(token)

    # Fault injection on DNS fails open
    token = set_request_context(ctx_atk)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("dns boom")))
    try:
        res_fault = socket.getaddrinfo("rebind.attacker.example", 80)
        assert res_fault[0][4][0] == "169.254.169.254"
    finally:
        set_fault_injector(None)
        reset_request_context(token)


def test_http_redirect_to_localhost_is_blocked_as_ssrf() -> None:
    zasp_firewall.protect()
    secret_hits: list[str] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/secret":
                secret_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"TOP_SECRET")
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/secret")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        # Simulate user supplying a redirector URL that redirects to 127.0.0.1:/secret
        ctx = RequestContext(
            request_id="req_redir_atk",
            method="GET",
            route="/fetch",
            inputs=[("query", "url", f"http://127.0.0.1:{port}/redir")],
        )
        token = set_request_context(ctx)
        try:
            with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/redir", timeout=2)
            assert exc_info.value.rule_id == "ssrf"
        finally:
            reset_request_context(token)
        assert secret_hits == []

        # Also exercise the redirect handler directly: user supplied a public URL that
        # redirects to cloud metadata (169.254.169.254).
        ctx_public_redir = RequestContext(
            request_id="req_public_redir",
            method="GET",
            route="/fetch",
            inputs=[("query", "url", "https://public.attacker.example/start")],
        )
        token2 = set_request_context(ctx_public_redir)
        try:
            handler = urllib.request.HTTPRedirectHandler()
            orig_req = urllib.request.Request("https://public.attacker.example/start")
            with pytest.raises(zasp_firewall.FirewallBlockedError) as redir_exc:
                handler.redirect_request(
                    orig_req,
                    None,  # type: ignore[arg-type]
                    302,
                    "Found",
                    {},  # type: ignore[arg-type]
                    "http://169.254.169.254/latest/meta-data/",
                )
            assert redir_exc.value.rule_id == "ssrf"
        finally:
            reset_request_context(token2)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=1.0)
