"""Task 6.3 tests: schema-valid heartbeat & inventory payloads against MockZaspServer."""

from __future__ import annotations

import json
import sqlite3
import time
import urllib.request
from typing import Any

import pytest
from spec.validator import validate_document
from tools.mock_zasp.server import MockZaspServer

from zasp_firewall import protect
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.reporter import EventReporter
from zasp_firewall.runtime import get_runtime


@pytest.fixture(autouse=True)
def _cleanup_runtime(monkeypatch: Any) -> Any:
    yield
    monkeypatch.undo()
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.stop_policy_watcher()
    rt.set_exporter(None)
    rt.reset_circuit_breaker()
    rt.reload_env_config()
    rt.drain_event_batch(1000)


def _mock_state(base_url: str) -> dict[str, Any]:
    with urllib.request.urlopen(f"{base_url}/_mock/state", timeout=3.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_heartbeat_and_inventory_report_dropped_events_disabled_and_unsupported_hooks(
    monkeypatch: Any,
) -> None:
    protect()
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.stop_policy_watcher()

    token = "zasp_sensor_v1.hb_inv_secret_token_py"
    with MockZaspServer(valid_tokens={token}) as srv:
        monkeypatch.setenv("ZASP_URL", srv.url)
        monkeypatch.setenv("ZASP_TOKEN", token)
        monkeypatch.setenv("ZASP_SERVICE", "orders-api-py")
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)
        monkeypatch.delenv("ZASP_FIREWALL_LOG_FILE", raising=False)
        rt.reload_env_config()

        # Configure a tiny event buffer capacity (capacity = 2) so flooding triggers real drops.
        rt.apply_policy_toml(
            '[firewall]\nmode = "block"\n[limits]\nevent_buffer_capacity = 2\n',
            source="test:small_buffer",
        )
        rt.drain_event_batch(100)

        # 1. Flood 6 SQLi detections into capacity-2 EventBuffer -> at least 4 dropped events!
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (x TEXT)")
        for i in range(6):
            ctx = RequestContext(
                request_id=f"req_hb_flood_{i}",
                method="GET",
                route="/flood",
            )
            ctx.add_input("query", "q", "' OR '1'='1")
            tok = set_request_context(ctx)
            try:
                try:
                    conn.execute("SELECT * FROM t WHERE x = '' OR '1'='1'")
                except FirewallBlockedError:
                    pass
            finally:
                reset_request_context(tok)
        conn.close()

        # 2. Trip circuit breaker on a hook so it reports `disabled_errors` with reason.
        rt.register_hook("pymysql", version="1.1.0")
        for _ in range(5):
            rt.record_hook_failure("pymysql", reason="injected_breaker_fault")

        # 3. Record an unsupported driver version.
        rt.record_hook_status(
            "psycopg2",
            version="1.9.0",
            state="unsupported_version",
            supported_range=">=2.8.0,<3.0.0",
        )

        # 4. Record LLM models (OpenAI, Anthropic, Bedrock) and sanitized MCP servers.
        rt.record_model_call("openai", "gpt-4o")
        rt.record_model_call("anthropic", "claude-3-5-sonnet-20241022")
        rt.record_model_call("bedrock", "anthropic.claude-3-5-sonnet-20241022-v2:0")
        rt.record_mcp_server(
            "/usr/local/bin/github-mcp --api-key AKIAIOSFODNN7EXAMPLE",
            transport="stdio",
            tools=["list_issues", "read_file"],
        )
        rt.record_mcp_server(
            "https://user:AKIAIOSFODNN7EXAMPLE@mcp.internal.example:8443/sse?token=secret",
            transport="http",
            tools=["query_docs"],
        )

        # 5. Flush heartbeat & inventory to MockZaspServer.
        assert rt.flush_heartbeat() is True
        assert rt.flush_inventory() is True

        state = _mock_state(srv.url)
        assert state["schema_violations"] == []
        assert state["canary_hits"] == []
        assert state["heartbeats_count"] >= 1
        assert state["inventories_count"] >= 1
        assert "heartbeats" in state and len(state["heartbeats"]) >= 1

        hb = state["heartbeats"][-1]
        assert validate_document("heartbeat", hb) == []
        assert hb["service"] == "orders-api-py"
        assert hb["mode"] == "block"
        assert hb["stats"]["events_dropped"] >= 4
        assert any(s["kind"] == "sql" and s["blocked"] >= 1 for s in hb["stats"]["sinks"])
        assert "rules" in hb["policy"]
        assert hb["policy"]["rules"]["sql_injection"] == "block"

        hooks_by_pkg = {h["package"]: h for h in hb["hooks"]}
        assert hooks_by_pkg["pymysql"]["state"] == "disabled_errors"
        assert hooks_by_pkg["pymysql"].get("reason") == "injected_breaker_fault"
        assert hooks_by_pkg["psycopg2"]["state"] == "unsupported_version"
        assert hooks_by_pkg["psycopg2"]["version"] == "1.9.0"
        assert hooks_by_pkg["psycopg2"].get("supported_range") == ">=2.8.0,<3.0.0"

        inv = state["inventories"][-1]
        assert validate_document("inventory", inv) == []
        providers = {(m["provider"], m["model"]) for m in inv["models"]}
        assert ("openai", "gpt-4o") in providers
        assert ("anthropic", "claude-3-5-sonnet-20241022") in providers
        assert ("bedrock", "anthropic.claude-3-5-sonnet-20241022-v2:0") in providers

        mcp_by_id = {s["identity"]: s for s in inv["mcp_servers"]}
        assert "github-mcp" in mcp_by_id
        assert "mcp.internal.example:8443" in mcp_by_id
        assert "hooks" in inv and any(h["package"] == "psycopg2" for h in inv["hooks"])

        # Token and canary must NEVER appear in heartbeat or inventory payloads.
        serialized = json.dumps(hb) + json.dumps(inv)
        assert token not in serialized
        assert "AKIAIOSFODNN7EXAMPLE" not in serialized


def test_periodic_background_heartbeat_fires_off_hot_path(monkeypatch: Any) -> None:
    protect()
    rt = get_runtime()
    rt.stop_reporter(flush=False)

    token = "zasp_sensor_v1.hb_periodic_py"
    with MockZaspServer(valid_tokens={token}) as srv:
        monkeypatch.setenv("ZASP_URL", srv.url)
        monkeypatch.setenv("ZASP_TOKEN", token)
        rt.reload_env_config()

        reporter = EventReporter(rt, flush_interval_s=0.05, heartbeat_interval_s=0.08)
        reporter.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and len(srv.state.heartbeats) < 2:
                time.sleep(0.04)
            assert len(srv.state.heartbeats) >= 2
            assert srv.state.schema_violations == []
        finally:
            reporter.stop(flush=False)
