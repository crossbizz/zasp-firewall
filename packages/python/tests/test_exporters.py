"""Task 6.2 tests: Exporter interface, HTTP, JSONL, and composite adapters."""

from __future__ import annotations

import json
import socket
import sqlite3
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from spec.validator import validate_document
from tools.mock_zasp.canary import CanaryScanner
from tools.mock_zasp.server import MockZaspServer

from zasp_firewall import protect
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.exporters import (
    CompositeExporter,
    ExporterRegistry,
    ExportResult,
    FirewallHttpExporter,
    JsonlFileExporter,
)
from zasp_firewall.runtime import get_runtime


@pytest.fixture(autouse=True)
def _cleanup_exporter() -> Any:
    yield
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.set_exporter(None)
    rt.reload_env_config()
    rt.drain_event_batch(1000)


def _mock_state(base_url: str) -> dict[str, Any]:
    with urllib.request.urlopen(f"{base_url}/_mock/state", timeout=3.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _run_e2e_workload(rt: Any, *, sqli_input: str = "' OR '1'='1") -> None:
    """Exercise attack block, benign allow, and discovery against real sqlite3."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items (name) VALUES ('widget')")

    # 1. Attack must be blocked and emit an event.
    attack_ctx = RequestContext(
        request_id="req_exp_attack",
        method="GET",
        route="/items",
        user_id="usr_exp",
        user_role="analyst",
    )
    attack_ctx.add_input("query", "q", sqli_input)
    tok = set_request_context(attack_ctx)
    try:
        blocked = False
        try:
            conn.execute(f"SELECT name FROM items WHERE name = '{sqli_input}'")
        except FirewallBlockedError:
            blocked = True
        assert blocked, "expected SQLi attack to be blocked"
    finally:
        reset_request_context(tok)

    # 2. Benign parameterized query must be allowed.
    benign_ctx = RequestContext(
        request_id="req_exp_benign",
        method="GET",
        route="/items",
    )
    benign_ctx.add_input("query", "q", "widget")
    tok = set_request_context(benign_ctx)
    try:
        rows = conn.execute("SELECT name FROM items WHERE name = ?", ("widget",)).fetchall()
        assert rows == [("widget",)]
    finally:
        reset_request_context(tok)
    conn.close()

    # 3. Record LLM & MCP discovery for inventory export.
    rt.record_model_call("openai", "gpt-4o-mini")
    rt.record_mcp_server("github-mcp", transport="stdio", tools=["list_issues"])


def test_same_e2e_suite_passes_through_http_and_jsonl_adapters(monkeypatch: Any) -> None:
    protect()
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.stop_policy_watcher()

    # --- Adapter 1: FirewallHttpExporter against live MockZaspServer ---
    with MockZaspServer(valid_tokens={"tok-exp-http"}) as srv:
        monkeypatch.setenv("ZASP_URL", srv.url)
        monkeypatch.setenv("ZASP_TOKEN", "tok-exp-http")
        monkeypatch.delenv("ZASP_FIREWALL_LOG_FILE", raising=False)
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)
        rt.reload_env_config()
        rt.set_exporter(
            FirewallHttpExporter(
                base_url=srv.url,
                token="tok-exp-http",
                timeout_s=3.0,
            )
        )
        rt.drain_event_batch(100)

        _run_e2e_workload(rt)
        assert rt.flush_reporter() is True
        assert rt.flush_heartbeat() is True
        assert rt.flush_inventory() is True

        state = _mock_state(srv.url)
        assert state["events_count"] >= 1
        assert state["heartbeats_count"] >= 1
        assert state["inventories_count"] >= 1
        assert state["schema_violations"] == []
        assert state["canary_hits"] == []

    # --- Adapter 2: JsonlFileExporter with zero outbound network ---
    with tempfile.TemporaryDirectory() as tmp:
        jsonl_path = Path(tmp) / "events.jsonl"
        monkeypatch.delenv("ZASP_URL", raising=False)
        monkeypatch.delenv("ZASP_TOKEN", raising=False)
        monkeypatch.setenv("ZASP_FIREWALL_LOG_FILE", str(jsonl_path))
        rt.reload_env_config()
        rt.set_exporter(None)  # Auto-selects JsonlFileExporter from env/config.
        rt.drain_event_batch(100)

        outbound_calls = 0
        orig_connect = socket.socket.connect

        def _counting_connect(self: socket.socket, address: Any) -> Any:
            nonlocal outbound_calls
            outbound_calls += 1
            return orig_connect(self, address)

        monkeypatch.setattr(socket.socket, "connect", _counting_connect)

        _run_e2e_workload(rt)
        assert rt.flush_reporter() is True
        assert rt.flush_heartbeat() is True
        assert rt.flush_inventory() is True
        assert outbound_calls == 0, f"expected 0 outbound sockets, saw {outbound_calls}"

        lines = [line for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line]
        assert len(lines) >= 3
        seen_kinds: set[str] = set()
        for raw_line in lines:
            record = json.loads(raw_line)
            kind = record["kind"]
            seen_kinds.add(kind)
            errors = validate_document(kind, record, reporting_mode="metadata_only")
            assert errors == [], f"schema errors for {kind}: {errors}"
        assert seen_kinds == {"events", "heartbeat", "inventory"}

    rt.set_exporter(None)


def test_jsonl_exporter_never_leaks_canaries_or_token(monkeypatch: Any) -> None:
    protect()
    rt = get_runtime()
    rt.stop_reporter(flush=False)

    secret_token = "zasp_live_super_secret_jsonl_token_999"
    canary_sql = "ZASP_CANARY_SQL_LITERAL_998877"
    canary_ssn = "123-45-6789"
    with tempfile.TemporaryDirectory() as tmp:
        jsonl_path = Path(tmp) / "privacy.jsonl"
        monkeypatch.delenv("ZASP_URL", raising=False)
        monkeypatch.setenv("ZASP_TOKEN", secret_token)
        monkeypatch.setenv("ZASP_FIREWALL_LOG_FILE", str(jsonl_path))
        rt.reload_env_config()
        rt.set_exporter(JsonlFileExporter(jsonl_path, token_to_redact=secret_token))
        rt.drain_event_batch(100)

        _run_e2e_workload(rt, sqli_input=f"' OR name = '{canary_sql}' OR '{canary_ssn}'='--")
        assert rt.flush_reporter() is True
        assert rt.flush_heartbeat() is True
        assert rt.flush_inventory() is True

        raw_bytes = jsonl_path.read_bytes()
        text = raw_bytes.decode("utf-8")
        assert secret_token not in text
        assert canary_sql not in text
        assert canary_ssn not in text
        scanner = CanaryScanner()
        hits = scanner.scan("jsonl", b"", raw_bytes, raw_bytes)
        assert hits == [], f"canary leaked into JSONL file: {hits}"

    rt.set_exporter(None)


def test_composite_exporter_retry_dedup_and_registry(monkeypatch: Any) -> None:
    protect()
    rt = get_runtime()
    rt.stop_reporter(flush=False)

    registry = ExporterRegistry()
    assert "firewall_http" in registry.names()
    assert "jsonl_file" in registry.names()

    received_custom: list[dict[str, Any]] = []

    class _CustomAdapter:
        name = "custom_third_adapter"

        def export_events(self, batch: dict[str, Any]) -> ExportResult:
            received_custom.append(batch)
            return ExportResult(status="ok")

        def export_heartbeat(self, payload: dict[str, Any]) -> ExportResult:
            return ExportResult(status="ok")

        def export_inventory(self, payload: dict[str, Any]) -> ExportResult:
            return ExportResult(status="ok")

        def close(self) -> None:
            return None

    registry.register("custom_third_adapter", lambda **_: _CustomAdapter())
    custom = registry.create("custom_third_adapter")
    assert custom.name == "custom_third_adapter"

    with tempfile.TemporaryDirectory() as tmp:
        jsonl_path = Path(tmp) / "composite.jsonl"
        with MockZaspServer(valid_tokens={"tok-comp"}) as srv:
            # Inject one 503 on /api/v1/firewall/events so HTTP retries while JSONL succeeds once.
            req = urllib.request.Request(
                f"{srv.url}/_mock/faults",
                data=json.dumps(
                    {"path": "/api/v1/firewall/events", "status": 503, "remaining": 1}
                ).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=3.0):
                pass

            http_exp = FirewallHttpExporter(base_url=srv.url, token="tok-comp", timeout_s=3.0)
            file_exp = JsonlFileExporter(jsonl_path)
            composite = CompositeExporter([http_exp, file_exp, custom])
            rt.set_exporter(composite)
            rt.drain_event_batch(100)

            _run_e2e_workload(rt)
            # First flush fails on HTTP 503 (requeues batch) while file + custom succeed once.
            assert rt.flush_reporter() is False
            # Second flush succeeds on HTTP and MUST NOT duplicate JSONL or custom write.
            assert rt.flush_reporter() is True

            state = _mock_state(srv.url)
            assert state["events_count"] == 1
            file_event_lines = [
                json.loads(line)
                for line in jsonl_path.read_text(encoding="utf-8").splitlines()
                if line and json.loads(line).get("kind") == "events"
            ]
            assert len(file_event_lines) == 1
            assert len(received_custom) == 1

    rt.set_exporter(None)
