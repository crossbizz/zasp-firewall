"""Integration tests for Task 4.5: MCP server & tool discovery and canary-free inventory."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import mcp.client.stdio as mcp_stdio
import mcp.client.streamable_http as mcp_http
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.server.mcpserver import MCPServer

import zasp_firewall
from zasp_firewall import set_user
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.hooks.mcp_client_hook import install_mcp_client_hook
from zasp_firewall.runtime import get_runtime

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from spec.validator import validate_document  # noqa: E402
from tools.mock_zasp.canary import DEFAULT_CANARIES  # noqa: E402
from tools.mock_zasp.server import MockZaspServer  # noqa: E402

STDIO_PEER = Path(__file__).resolve().parent / "helpers" / "mcp_stdio_peer.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_python_mcp_discovery_reports_servers_and_tools_with_zero_canary_leak() -> None:
    zasp_firewall.protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.discovery.reset()
    runtime.reset_circuit_breaker()
    runtime.drain_event_batch(100)
    runtime.stop_reporter()

    port = _free_port()
    srv = MCPServer("http-discovery-peer")

    @srv.tool()
    def read_doc(doc_id: str) -> str:
        """Read a document."""
        return f"doc:{doc_id}"

    @srv.tool()
    def exec_shell(cmd: str) -> str:
        """Execute a shell command."""
        return f"ran:{cmd}"

    app = srv.streamable_http_app(json_response=True, stateless_http=True)
    uv_server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not uv_server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert uv_server.started

    token = "zasp_live_mcp_discovery_py_token_778899"
    stdio_identity = os.path.basename(sys.executable)
    http_identity = f"127.0.0.1:{port}"
    api_canary = DEFAULT_CANARIES["api_key"]
    prompt_canary = DEFAULT_CANARIES["prompt"]
    ssn_canary = DEFAULT_CANARIES["ssn"]

    prev_url = os.environ.get("ZASP_URL")
    prev_tok = os.environ.get("ZASP_TOKEN")
    prev_svc = os.environ.get("ZASP_SERVICE")
    try:
        with MockZaspServer(valid_tokens={token}) as mock_zasp:
            os.environ["ZASP_URL"] = mock_zasp.url
            os.environ["ZASP_TOKEN"] = token
            os.environ["ZASP_SERVICE"] = "mcp-discovery-py"
            runtime.reload_env_config()
            # Configure MCP policy so read_* is allowed and exec_shell triggers a blocked event.
            base = json.loads(runtime.config.to_core_config_json(version=20))
            base["mcp"] = {
                "registry": [
                    {"identity": stdio_identity, "status": "approved"},
                    {"identity": http_identity, "status": "approved"},
                ],
                "unapproved_servers": "refuse",
                "denied_tool_risks": ["execute"],
                "roles": {"analyst": {"allow_tools": ["*:read_*"]}},
            }
            runtime.swap_config_json(json.dumps(base))
            runtime.start_reporter()

            async def _exercise() -> None:
                tok = set_request_context(RequestContext(method="POST", route="/agent/discover"))
                set_user("usr_analyst", role="analyst")
                try:
                    # 1. Stdio MCP server with canary secrets planted in CLI args & env
                    params = StdioServerParameters(
                        command=sys.executable,
                        args=[str(STDIO_PEER), "--api-key", api_canary, "--prompt", prompt_canary],
                        env={
                            **os.environ,
                            "MCP_API_SECRET": api_canary,
                            "MCP_USER_SSN": ssn_canary,
                        },
                    )
                    async with mcp_stdio.stdio_client(params) as (r_s, w_s):
                        async with ClientSession(r_s, w_s) as sess:
                            await sess.initialize()
                            await sess.list_tools()
                            await sess.call_tool("read_note", {"topic": prompt_canary})
                            await sess.call_tool(
                                "exec_shell",
                                {"command": f"echo {api_canary} {ssn_canary}"},
                            )

                    # 2. HTTP MCP server with canary secret planted in URL query & tool args
                    url = f"http://{http_identity}/mcp?token={api_canary}"
                    async with mcp_http.streamable_http_client(url) as (r_h, w_h):
                        async with ClientSession(r_h, w_h) as sess:
                            await sess.initialize()
                            await sess.list_tools()
                            await sess.call_tool("read_doc", {"doc_id": "42"})
                            await sess.call_tool("exec_shell", {"cmd": f"id {prompt_canary}"})
                finally:
                    reset_request_context(tok)

            asyncio.run(_exercise())

            runtime.stop_reporter()
            runtime.flush_reporter()
            assert runtime.flush_inventory() is True

            assert mock_zasp.state.schema_violations == []
            assert mock_zasp.state.canary_hits == []
            assert len(mock_zasp.state.inventories) >= 1
            assert len(mock_zasp.state.events) >= 2

            inv = mock_zasp.state.inventories[-1]
            assert validate_document("inventory", inv) == []

            by_key = {(s["identity"], s["transport"]): s for s in inv["mcp_servers"]}
            assert (stdio_identity, "stdio") in by_key
            assert (http_identity, "streamable_http") in by_key

            stdio_entry = by_key[(stdio_identity, "stdio")]
            assert "read_note" in stdio_entry["tools"]
            assert "exec_shell" in stdio_entry["tools"]
            assert "delete_note" in stdio_entry["tools"]
            for forbidden in ("args", "arguments", "env"):
                assert forbidden not in stdio_entry

            http_entry = by_key[(http_identity, "streamable_http")]
            assert "read_doc" in http_entry["tools"]
            assert "exec_shell" in http_entry["tools"]
            for forbidden in ("args", "arguments", "env"):
                assert forbidden not in http_entry

            # Verify zero canary or secret leaks across all sent inventories & events.
            wire_blob = json.dumps(
                {"inventories": mock_zasp.state.inventories, "events": mock_zasp.state.events}
            )
            for secret in (api_canary, prompt_canary, ssn_canary, "--api-key", "MCP_API_SECRET"):
                assert secret not in wire_blob
    finally:
        uv_server.should_exit = True
        thread.join(timeout=5.0)
        runtime.stop_reporter()
        if prev_url is None:
            os.environ.pop("ZASP_URL", None)
        else:
            os.environ["ZASP_URL"] = prev_url
        if prev_tok is None:
            os.environ.pop("ZASP_TOKEN", None)
        else:
            os.environ["ZASP_TOKEN"] = prev_tok
        if prev_svc is None:
            os.environ.pop("ZASP_SERVICE", None)
        else:
            os.environ["ZASP_SERVICE"] = prev_svc
        runtime.reload_env_config()
