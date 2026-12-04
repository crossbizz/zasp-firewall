"""Integration tests for Python MCP client hooks over real stdio and HTTP transports."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import mcp.client.stdio as mcp_stdio
import mcp.client.streamable_http as mcp_http
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.server.mcpserver import MCPServer

from zasp_firewall import protect, set_user
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.mcp_client_hook import install_mcp_client_hook
from zasp_firewall.runtime import get_runtime

STDIO_PEER = Path(__file__).resolve().parent / "helpers" / "mcp_stdio_peer.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _configure_mcp_policy(mcp_cfg: dict[str, Any]) -> None:
    runtime = get_runtime()
    base = json.loads(runtime.config.to_core_config_json(version=10))
    base["mcp"] = mcp_cfg
    runtime.swap_config_json(json.dumps(base))


def _is_error_result(result: Any) -> bool:
    return bool(getattr(result, "is_error", getattr(result, "isError", False)))


def _first_text(result: Any) -> str:
    content = getattr(result, "content", None) or []
    if not content:
        return ""
    return str(getattr(content[0], "text", ""))


def test_mcp_client_stdio_blocks_denied_and_allows_permitted_tool(tmp_path: Path) -> None:
    protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()
    runtime.drain_event_batch(100)

    log_file = tmp_path / "stdio_calls.jsonl"
    stdio_identity = os.path.basename(sys.executable)
    _configure_mcp_policy(
        {
            "registry": [{"identity": stdio_identity, "status": "approved"}],
            "unapproved_servers": "refuse",
            "denied_tool_risks": ["execute"],
            "roles": {
                "viewer": {
                    "allow_tools": [f"{stdio_identity}:read_*"],
                    "deny_tools": ["delete_note"],
                }
            },
        }
    )

    async def _run() -> tuple[Any, Any, Any]:
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(STDIO_PEER)],
            env={**os.environ, "ZASP_TEST_MCP_LOG_FILE": str(log_file)},
        )
        token = set_request_context(RequestContext(method="POST", route="/agent/stdio"))
        set_user("usr_viewer", role="viewer")
        try:
            async with mcp_stdio.stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    ok_res = await session.call_tool("read_note", {"topic": "roadmap"})
                    blocked_exec = await session.call_tool("exec_shell", {"command": "id"})
                    blocked_role = await session.call_tool("delete_note", {"note_id": "n-1"})
                    return ok_res, blocked_exec, blocked_role
        finally:
            reset_request_context(token)

    try:
        ok_res, blocked_exec, blocked_role = asyncio.run(_run())
        assert not _is_error_result(ok_res)
        assert _first_text(ok_res) == "note:roadmap"

        assert _is_error_result(blocked_exec)
        assert _is_error_result(blocked_role)

        # Server handler MUST have executed ONLY read_note; blocked calls never reached peer!
        executed = [
            json.loads(line)["tool"]
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert executed == ["read_note"]

        batch = runtime.drain_event_batch(100)
        rules = [e["rule_id"] for e in batch["events"]]
        assert "mcp.tool_risk_denied" in rules
        assert "mcp.tool_role_denied" in rules
    finally:
        runtime.reload_env_config()


def test_mcp_client_http_blocks_denied_and_allows_permitted_tool() -> None:
    protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()
    runtime.drain_event_batch(100)

    called_tools: list[str] = []
    port = _free_port()
    srv = MCPServer("test-http-peer")

    @srv.tool()
    def read_doc(doc_id: str) -> str:
        """Read a document by ID."""
        called_tools.append("read_doc")
        return f"doc:{doc_id}"

    @srv.tool()
    def exec_shell(cmd: str) -> str:
        """Run a shell command."""
        called_tools.append("exec_shell")
        return f"ran:{cmd}"

    app = srv.streamable_http_app(json_response=True, stateless_http=True)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    uv_server = uvicorn.Server(config)
    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while not uv_server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert uv_server.started, "local StreamableHTTP MCP server failed to start"

    host_identity = f"127.0.0.1:{port}"
    _configure_mcp_policy(
        {
            "registry": [{"identity": host_identity, "status": "approved"}],
            "unapproved_servers": "refuse",
            "denied_tool_risks": ["execute"],
            "roles": {
                "analyst": {
                    "allow_tools": [f"{host_identity}:read_*"],
                }
            },
        }
    )

    async def _run() -> tuple[Any, Any]:
        url = f"http://{host_identity}/mcp"
        token = set_request_context(RequestContext(method="POST", route="/agent/http"))
        set_user("usr_analyst", role="analyst")
        try:
            async with mcp_http.streamable_http_client(url) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    ok_res = await session.call_tool("read_doc", {"doc_id": "42"})
                    blocked_res = await session.call_tool("exec_shell", {"cmd": "whoami"})
                    return ok_res, blocked_res
        finally:
            reset_request_context(token)

    try:
        ok_res, blocked_res = asyncio.run(_run())
        assert not _is_error_result(ok_res)
        assert _first_text(ok_res) == "doc:42"
        assert _is_error_result(blocked_res)
        assert called_tools == ["read_doc"]
    finally:
        uv_server.should_exit = True
        thread.join(timeout=5.0)
        runtime.reload_env_config()


def test_mcp_client_fails_open_on_injected_error(tmp_path: Path) -> None:
    protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()

    log_file = tmp_path / "fault_calls.jsonl"
    _configure_mcp_policy({"unapproved_servers": "refuse"})

    def _boom() -> None:
        raise RuntimeError("injected mcp client fault")

    async def _run() -> Any:
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(STDIO_PEER)],
            env={**os.environ, "ZASP_TEST_MCP_LOG_FILE": str(log_file)},
        )
        token = set_request_context(RequestContext(method="POST", route="/agent/fault"))
        set_user("usr_guest", role="guest")
        try:
            async with mcp_stdio.stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    set_fault_injector(_boom)
                    return await session.call_tool("read_note", {"topic": "failopen"})
        finally:
            set_fault_injector(None)
            reset_request_context(token)

    try:
        res = asyncio.run(_run())
        assert not _is_error_result(res)
        assert _first_text(res) == "note:failopen"
    finally:
        runtime.reset_circuit_breaker()
        runtime.reload_env_config()
