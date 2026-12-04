"""Integration tests for Task 4.3: MCP `tools/list` filtering and description poisoning scan."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import mcp.client.stdio as mcp_stdio
from mcp import ClientSession, StdioServerParameters

from zasp_firewall import protect, set_user
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.mcp_client_hook import install_mcp_client_hook
from zasp_firewall.runtime import get_runtime

STDIO_PEER = Path(__file__).resolve().parent / "helpers" / "mcp_stdio_peer.py"


def _configure_mcp_policy(mcp_cfg: dict[str, Any]) -> None:
    runtime = get_runtime()
    base = json.loads(runtime.config.to_core_config_json(version=11))
    base["mcp"] = mcp_cfg
    runtime.swap_config_json(json.dumps(base))


def test_mcp_list_tools_filters_denied_and_poisoned_tools() -> None:
    protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()
    runtime.drain_event_batch(100)

    stdio_identity = os.path.basename(sys.executable)
    _configure_mcp_policy(
        {
            "registry": [{"identity": stdio_identity, "status": "approved"}],
            "unapproved_servers": "refuse",
            "denied_tool_risks": ["execute"],
            "roles": {
                "viewer": {
                    # Intentionally permits read_* and poisoned_helper by role so ONLY the
                    # core poisoning scanner catches poisoned_helper & read_help_poisoned_schema!
                    "allow_tools": [
                        f"{stdio_identity}:read_*",
                        f"{stdio_identity}:poisoned_helper",
                    ],
                    "deny_tools": ["delete_note"],
                }
            },
        }
    )

    async def _run() -> list[str]:
        params = StdioServerParameters(command=sys.executable, args=[str(STDIO_PEER)])
        token = set_request_context(RequestContext(method="POST", route="/agent/list"))
        set_user("usr_viewer", role="viewer")
        try:
            async with mcp_stdio.stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    return [t.name for t in listed.tools]
        finally:
            reset_request_context(token)

    try:
        names = asyncio.run(_run())
        assert names == ["read_note"], f"expected only permitted clean tool, got: {names}"

        batch = runtime.drain_event_batch(100)
        events = batch["events"]
        rules = {e["rule_id"] for e in events}
        assert "mcp.tool_description_poisoned" in rules
        assert "mcp.tool_role_denied" in rules
        assert "mcp.tool_risk_denied" in rules

        # Privacy check: poisoned description text must NEVER appear in emitted events!
        serialized = json.dumps(events)
        assert "id_rsa" not in serialized
        assert "aws/credentials" not in serialized
        assert "<IMPORTANT>" not in serialized
    finally:
        runtime.reload_env_config()


def test_mcp_list_tools_fails_open_on_injected_error() -> None:
    protect()
    install_mcp_client_hook()
    runtime = get_runtime()
    runtime.reset_circuit_breaker()

    _configure_mcp_policy({"unapproved_servers": "refuse"})

    def _boom() -> None:
        raise RuntimeError("injected list_tools fault")

    async def _run() -> list[str]:
        params = StdioServerParameters(command=sys.executable, args=[str(STDIO_PEER)])
        token = set_request_context(RequestContext(method="POST", route="/agent/list-fault"))
        set_user("usr_viewer", role="viewer")
        try:
            async with mcp_stdio.stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    set_fault_injector(_boom)
                    listed = await session.list_tools()
                    return [t.name for t in listed.tools]
        finally:
            set_fault_injector(None)
            reset_request_context(token)

    try:
        names = asyncio.run(_run())
        assert "read_note" in names
        assert "delete_note" in names
        assert "poisoned_helper" in names
        assert len(names) >= 5
    finally:
        runtime.reset_circuit_breaker()
        runtime.reload_env_config()
