"""Task 6.4 snapshot tests: banners, detection lines, 403 body, on_block, set_user, set_agent."""

from __future__ import annotations

import asyncio
import http.server
import json
import logging
import sqlite3
import threading
import urllib.request
from typing import Any

import pytest

from zasp_firewall import FirewallBlockedError, on_block, protect, set_agent, set_user
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.guardrail_scan import scan_text
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware
from zasp_firewall.middleware.wsgi import ZaspWSGIFirewallMiddleware
from zasp_firewall.runtime import get_runtime
from zasp_firewall.ux import (
    DEFAULT_BLOCK_ERROR,
    format_detection_line,
    format_startup_line,
    resolve_blocked_response,
)


@pytest.fixture(autouse=True)
def _cleanup_ux(monkeypatch: Any) -> Any:
    yield
    monkeypatch.undo()
    on_block(None)
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.reload_env_config()
    rt.drain_event_batch(1000)


def test_startup_line_snapshots() -> None:
    # Verbatim standalone start-up line from docs/implementation-plan.md §2.4
    standalone = format_startup_line(
        version="0.1.0",
        mode="block",
        hooks=["fastapi", "psycopg2", "openai", "mcp"],
        zasp_url=None,
        zasp_token=None,
    )
    assert standalone == (
        "zasp-firewall 0.1.0 active · mode=block · "
        "hooks: fastapi, psycopg2, openai, mcp · "
        "zasp: not configured (findings in this log)"
    )

    # Zasp-configured start-up line shows host ONLY and NEVER token
    secret_token = "zasp_sensor_v1.super_secret_startup_tok"
    configured = format_startup_line(
        version="0.1.0",
        mode="monitor",
        hooks=["fastapi", "psycopg2"],
        zasp_url="https://app.zasp.io:8443/api/ingest?x=1",
        zasp_token=secret_token,
    )
    assert configured == (
        "zasp-firewall 0.1.0 active · mode=monitor · "
        "hooks: fastapi, psycopg2 · zasp: app.zasp.io:8443"
    )
    assert secret_token not in configured


def test_detection_line_snapshots() -> None:
    # Verbatim BLOCKED detection line from docs/implementation-plan.md §2.4
    blocked = format_detection_line(
        action="block",
        rule_id="sql_injection",
        method="POST",
        route="/orders/search",
        input_source="body.filters.name",
        callsite="app/orders.py:88",
        request_id="req_98234",
    )
    assert blocked == (
        "zasp-firewall BLOCKED sql_injection · POST /orders/search · "
        "input body.filters.name · app/orders.py:88 · req_98234"
    )

    monitored = format_detection_line(
        action="monitor",
        rule_id="injection.instruction_override",
        method="POST",
        route="/ai/chat",
        input_source="llm.input",
        callsite="app/chat.py:42",
        request_id="req_98235",
    )
    assert monitored == (
        "zasp-firewall MONITORED injection.instruction_override · POST /ai/chat · "
        "input llm.input · app/chat.py:42 · req_98235"
    )

    redacted = format_detection_line(
        action="redact",
        rule_id="pii.us_ssn",
        method="POST",
        route="/ai/chat",
        input_source="llm.input",
        callsite="app/chat.py:44",
        request_id="req_98236",
        agent_id="agent-support-1",
    )
    assert redacted == (
        "zasp-firewall REDACTED pii.us_ssn · POST /ai/chat · "
        "input llm.input · app/chat.py:44 · req_98236 · agent agent-support-1"
    )


def test_default_403_and_on_block_across_asgi_and_wsgi() -> None:
    protect()

    async def _raw_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
        _ = (scope, receive, send)
        raise FirewallBlockedError(rule_id="sql_injection", request_id="req_snap_403")

    asgi_app = ZaspASGIFirewallMiddleware(_raw_asgi)

    async def _call_asgi(
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/orders/search",
            "query_string": b"",
            "headers": headers or [],
        }
        status = 500
        resp_headers: dict[str, str] = {}
        chunks: list[bytes] = []

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = int(msg["status"])
                resp_headers.update(
                    {k.decode("latin1").lower(): v.decode("latin1") for k, v in msg["headers"]}
                )
            elif msg["type"] == "http.response.body":
                chunks.append(bytes(msg.get("body", b"")))

        await asgi_app(scope, _recv, _send)
        return status, resp_headers, json.loads(b"".join(chunks).decode("utf-8"))

    # 1. Exact default 403 body (never leaks rule_id)
    on_block(None)
    st, hdrs, body = asyncio.run(_call_asgi())
    assert st == 403
    assert hdrs["content-type"] == "application/json"
    assert body == {"error": DEFAULT_BLOCK_ERROR, "request_id": "req_snap_403"}
    assert "sql_injection" not in json.dumps(body)

    # 2. Custom on_block with status, body, and headers (ASGI)
    on_block(
        lambda ctx: {
            "status": 429,
            "body": {"error": "custom_blocked", "trace": ctx["request_id"]},
            "headers": {"X-Zasp-Custom": "applied"},
        }
    )
    st2, hdrs2, body2 = asyncio.run(_call_asgi())
    assert st2 == 429
    assert hdrs2.get("x-zasp-custom") == "applied"
    assert body2 == {"error": "custom_blocked", "trace": "req_snap_403"}

    # 3. Custom on_block on WSGI
    def _raw_wsgi(environ: dict[str, Any], start_response: Any) -> Any:
        _ = (environ, start_response)
        raise FirewallBlockedError(rule_id="sql_injection", request_id="req_wsgi_403")

    wsgi_app = ZaspWSGIFirewallMiddleware(_raw_wsgi)
    captured_wsgi: dict[str, Any] = {}

    def _start_resp(status_str: str, headers_list: list[tuple[str, str]], exc_info: Any = None):
        _ = exc_info
        captured_wsgi["status"] = status_str
        captured_wsgi["headers"] = {k.lower(): v for k, v in headers_list}

    wsgi_body = b"".join(wsgi_app({"REQUEST_METHOD": "GET", "PATH_INFO": "/orders"}, _start_resp))
    assert captured_wsgi["status"].startswith("429")
    assert captured_wsgi["headers"].get("x-zasp-custom") == "applied"
    assert json.loads(wsgi_body.decode("utf-8")) == {
        "error": "custom_blocked",
        "trace": "req_wsgi_403",
    }

    # 4. Throwing on_block handler MUST fail open to default 403 body
    def _broken_handler(_ctx: dict[str, Any]) -> Any:
        raise RuntimeError("boom inside user on_block")

    on_block(_broken_handler)
    st3, _, body3 = asyncio.run(_call_asgi())
    assert st3 == 403
    assert body3 == {"error": "request_blocked", "request_id": "req_snap_403"}

    # Direct helper snapshot check
    status_d, body_d, headers_d = resolve_blocked_response(
        request_id="req_x", route="/r", method="GET", handler=None
    )
    assert status_d == 403
    assert body_d == {"error": "request_blocked", "request_id": "req_x"}
    assert headers_d == {}


def test_set_user_and_set_agent_header_propagation_logs_and_events(
    caplog: Any,
) -> None:
    protect()
    rt = get_runtime()
    rt.drain_event_batch(1000)

    # 1. Incoming X-Zasp-Agent-Id header extracted automatically in RequestContext
    inbound_ctx = RequestContext(method="POST", route="/agent/run")
    inbound_ctx.add_headers([(b"x-zasp-agent-id", b"agent-inbound-7")])
    assert inbound_ctx.agent_id == "agent-inbound-7"

    # 2. Outgoing X-Zasp-Agent-Id header propagation via stdlib http.client / urllib
    received_headers: dict[str, str] = {}

    class _EchoHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            for k, v in self.headers.items():
                received_headers[k.lower()] = v
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    class _FastHTTPServer(http.server.HTTPServer):
        def server_bind(self) -> None:
            http.server.socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = int(port)

    httpd = _FastHTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        ctx = RequestContext(request_id="req_agent_prop", method="POST", route="/orders/search")
        ctx.add_input("body", "filters.name", "' OR '1'='1")
        tok = set_request_context(ctx)
        try:
            set_user("usr_finance_42", role="finance")
            set_agent("agent-checkout-9")

            # Outgoing HTTP call (public/non-tainted URL) propagates X-Zasp-Agent-Id
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=3.0) as resp:
                assert resp.status == 200
            assert received_headers.get("x-zasp-agent-id") == "agent-checkout-9"

            # SQLi detection logs callsite + agent_id (zero raw payload) and emits actor fields
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE orders (name TEXT)")
            with caplog.at_level(logging.WARNING, logger="zasp_firewall"):
                with pytest.raises(FirewallBlockedError):
                    conn.execute("SELECT * FROM orders WHERE name = '' OR '1'='1'")
                # LLM guardrail redaction logs REDACTED + agent_id and never logs SSN
                redacted, verdict = scan_text(
                    direction="input",
                    text="Customer SSN is 123-45-6789",
                    sink_package="openai",
                    sink_operation="chat.completions.create",
                    provider="openai",
                    model="gpt-4o-mini",
                )
            conn.close()
            assert verdict["action"] == "redact"
            assert "[REDACTED:pii.us_ssn]" in redacted
        finally:
            reset_request_context(tok)
    finally:
        httpd.shutdown()
        httpd.server_close()

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "zasp-firewall BLOCKED sql_injection · POST /orders/search" in logs
    assert "agent agent-checkout-9" in logs
    assert "zasp-firewall REDACTED pii.us_ssn" in logs
    assert "123-45-6789" not in logs
    assert "' OR '1'='1" not in logs
    assert "test_ux_snapshots.py:" in logs

    batch = rt.drain_event_batch(100)
    sql_ev = next(e for e in batch["events"] if e["rule_id"] == "sql_injection")
    assert sql_ev["actor"]["user_id"] == "usr_finance_42"
    assert sql_ev["actor"]["role"] == "finance"
    assert sql_ev["actor"]["agent_id"] == "agent-checkout-9"

    llm_ev = next(e for e in batch["events"] if e["rule_id"] == "pii.us_ssn")
    assert llm_ev["ai"]["agent_id"] == "agent-checkout-9"
    assert llm_ev["actor"]["user_id"] == "usr_finance_42"
