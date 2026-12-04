"""Integration tests for Task 4.4: Python MCP server-side handler hooks."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from typing import Any

import httpx
import uvicorn
from mcp.server.lowlevel.server import Server as LowLevelServer
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolRequestParams, CallToolResult, TextContent
from starlette.middleware.base import BaseHTTPMiddleware

from zasp_firewall import protect, set_user
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.mcp_server_hook import install_mcp_server_hook
from zasp_firewall.runtime import get_runtime


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _configure_mcp_policy(mcp_cfg: dict[str, Any]) -> None:
    runtime = get_runtime()
    base = json.loads(runtime.config.to_core_config_json(version=12))
    base["mcp"] = mcp_cfg
    runtime.swap_config_json(json.dumps(base))


def _rpc_post(url: str, payload: dict[str, Any], role: str) -> dict[str, Any]:
    resp = httpx.post(
        url,
        json=payload,
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "X-Test-Role": role,
        },
        timeout=5.0,
    )
    assert resp.status_code == 200, f"unexpected status {resp.status_code}: {resp.text}"
    return resp.json()


class _RoleContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Any, call_next: Any) -> Any:
        token = set_request_context(RequestContext(method=request.method, route=request.url.path))
        role = request.headers.get("x-test-role", "")
        if role:
            set_user(f"usr_{role}", role=role)
        try:
            return await call_next(request)
        finally:
            reset_request_context(token)


def test_mcp_server_enforces_role_policy_and_blocks_denied_caller() -> None:
    protect()
    install_mcp_server_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()
    runtime.drain_event_batch(100)

    executed: list[tuple[str, str]] = []
    port = _free_port()
    srv = MCPServer("billing-mcp")

    @srv.tool()
    def read_invoice(invoice_id: str) -> str:
        """Read an invoice."""
        executed.append(("read_invoice", invoice_id))
        return f"invoice:{invoice_id}"

    @srv.tool()
    def delete_invoice(invoice_id: str) -> str:
        """Delete an invoice."""
        executed.append(("delete_invoice", invoice_id))
        return f"deleted:{invoice_id}"

    app = srv.streamable_http_app(json_response=True, stateless_http=True)
    app.add_middleware(_RoleContextMiddleware)

    uv_server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while not uv_server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert uv_server.started, "local MCP HTTP server failed to start"

    _configure_mcp_policy(
        {
            "registry": [{"identity": "billing-mcp", "status": "approved"}],
            "unapproved_servers": "refuse",
            "roles": {
                "viewer": {
                    "allow_tools": ["billing-mcp:read_*"],
                    "deny_tools": ["delete_invoice"],
                },
                "admin": {
                    "allow_tools": ["billing-mcp:*"],
                },
            },
        }
    )

    url = f"http://127.0.0.1:{port}/mcp"
    try:
        # 1. Viewer calling read_invoice -> ALLOWED
        read_res = _rpc_post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_invoice", "arguments": {"invoice_id": "inv-1"}},
            },
            role="viewer",
        )
        assert read_res["result"].get("isError") is not True
        assert read_res["result"]["content"][0]["text"] == "invoice:inv-1"

        # 2. Viewer calling delete_invoice -> BLOCKED (MCP tool error, callback NEVER runs)
        denied_res = _rpc_post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "delete_invoice", "arguments": {"invoice_id": "inv-9"}},
            },
            role="viewer",
        )
        assert denied_res["result"].get("isError") is True
        assert ("delete_invoice", "inv-9") not in executed

        # 3. Admin calling delete_invoice -> ALLOWED
        admin_res = _rpc_post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "delete_invoice", "arguments": {"invoice_id": "inv-9"}},
            },
            role="admin",
        )
        assert admin_res["result"].get("isError") is not True
        assert admin_res["result"]["content"][0]["text"] == "deleted:inv-9"

        assert executed == [("read_invoice", "inv-1"), ("delete_invoice", "inv-9")]

        batch = runtime.drain_event_batch(100)
        rules = [e["rule_id"] for e in batch["events"]]
        assert "mcp.tool_role_denied" in rules
    finally:
        uv_server.should_exit = True
        thread.join(timeout=5.0)
        runtime.reload_env_config()


def test_mcp_server_lowlevel_enforces_role_policy() -> None:
    protect()
    install_mcp_server_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()

    called: list[str] = []
    low = LowLevelServer("lowlevel-mcp")

    async def handle_call(_ctx: Any, params: CallToolRequestParams) -> CallToolResult:
        called.append(params.name)
        return CallToolResult(
            content=[TextContent(type="text", text=f"ran:{params.name}")],
            is_error=False,
        )

    low.add_request_handler("tools/call", CallToolRequestParams, handle_call)

    _configure_mcp_policy(
        {
            "registry": [{"identity": "lowlevel-mcp", "status": "approved"}],
            "unapproved_servers": "refuse",
            "roles": {"viewer": {"deny_tools": ["drop_table"]}},
        }
    )

    async def _run() -> CallToolResult:
        entry = low.get_request_handler("tools/call")
        assert entry is not None
        token = set_request_context(RequestContext(method="POST", route="/mcp"))
        set_user("usr_v", role="viewer")
        try:
            return await entry.handler(None, CallToolRequestParams(name="drop_table", arguments={}))
        finally:
            reset_request_context(token)

    try:
        res = asyncio.run(_run())
        assert bool(getattr(res, "is_error", getattr(res, "isError", False))) is True
        assert called == []
    finally:
        runtime.reload_env_config()


def test_mcp_server_fails_open_on_injected_error() -> None:
    protect()
    install_mcp_server_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()

    called: list[str] = []
    srv = MCPServer("fault-mcp")

    @srv.tool()
    def delete_invoice(invoice_id: str) -> str:
        """Delete an invoice."""
        called.append(invoice_id)
        return f"deleted:{invoice_id}"

    _configure_mcp_policy({"unapproved_servers": "refuse"})

    def _boom() -> None:
        raise RuntimeError("injected mcp server fault")

    async def _run() -> Any:
        token = set_request_context(RequestContext(method="POST", route="/mcp/fault"))
        set_user("usr_v", role="viewer")
        set_fault_injector(_boom)
        try:
            return await srv.call_tool("delete_invoice", {"invoice_id": "inv-failopen"})
        finally:
            set_fault_injector(None)
            reset_request_context(token)

    try:
        res = asyncio.run(_run())
        assert bool(getattr(res, "is_error", getattr(res, "isError", False))) is False
        assert called == ["inv-failopen"]
    finally:
        runtime.reset_circuit_breaker()
        runtime.reload_env_config()
