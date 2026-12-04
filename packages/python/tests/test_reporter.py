"""Integration tests for the Python background event reporter against MockZaspServer."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.parse
from collections.abc import Iterator
from typing import Any

import pytest
from e2e.python_fastapi.app import create_app
from tools.mock_zasp.server import MockZaspServer
from tools.mock_zasp.state import FaultConfig

from zasp_firewall.reporter import EventReporter
from zasp_firewall.runtime import get_runtime


def _drain_all_events(runtime: Any) -> None:
    while runtime.buffered_events() > 0:
        runtime.drain_event_batch(1000)


@pytest.fixture(autouse=True)
def _reset_runtime_after_test(monkeypatch: Any) -> Iterator[None]:
    yield
    monkeypatch.undo()
    runtime = get_runtime()
    runtime.stop_reporter()
    runtime.reload_env_config()
    _drain_all_events(runtime)


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    qs = urllib.parse.urlencode(query or {}).encode("ascii")
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": qs,
        "headers": headers,
        "client": ("127.0.0.1", 50000),
    }

    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))

    await app(scope, receive, send)
    body = json.loads(b"".join(chunks).decode("utf-8") or "{}")
    return status_code, body


def _wait_for_events(server: MockZaspServer, expected: int, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if len(server.state.events) >= expected:
            return
        time.sleep(0.05)


def test_python_reporter_sends_gzip_schema_valid_events_to_mock_zasp(
    monkeypatch: Any,
) -> None:
    token = "zasp_test_py_reporter_token_12345"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        monkeypatch.setenv("ZASP_URL", mock_zasp.url)
        monkeypatch.setenv("ZASP_TOKEN", token)
        monkeypatch.setenv("ZASP_FLUSH_INTERVAL_MS", "50")

        runtime = get_runtime()
        runtime.stop_reporter()
        _drain_all_events(runtime)
        runtime.reload_env_config()

        app = create_app()
        runtime.stop_reporter()
        reporter = EventReporter(runtime, flush_interval_s=0.05)
        reporter.start()
        try:
            status, body = asyncio.run(
                _asgi_request(app, "GET", "/users/search", query={"name": "' OR '1'='1"})
            )
            assert status == 403
            assert body["error"] == "request_blocked"

            reporter.notify()
            _wait_for_events(mock_zasp, 1)

            assert len(mock_zasp.state.events) == 1
            assert mock_zasp.state.schema_violations == []
            assert mock_zasp.state.canary_hits == []

            ev = mock_zasp.state.events[0]
            assert ev["rule_id"] == "sql_injection"
            assert ev["action"] == "block"
            assert ev["request"]["route"] == "/users/search"
            assert ev["actor"]["user_id"] == "usr_demo"
            assert ev["actor"]["role"] == "guest"
            assert "evidence" not in ev
            assert len(ev["payload"]["sha256"]) == 64
        finally:
            reporter.stop()


def test_python_reporter_hanging_server_does_not_slow_request_path(
    monkeypatch: Any,
) -> None:
    token = "zasp_test_py_hang_token_999"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        # Simulate a 3-second hanging Zasp ingestion endpoint.
        mock_zasp.state.set_fault("/api/v1/firewall/events", FaultConfig(delay_ms=3000))
        monkeypatch.setenv("ZASP_URL", mock_zasp.url)
        monkeypatch.setenv("ZASP_TOKEN", token)

        runtime = get_runtime()
        runtime.stop_reporter()
        _drain_all_events(runtime)
        runtime.reload_env_config()

        app = create_app()
        runtime.stop_reporter()
        reporter = EventReporter(runtime, flush_interval_s=0.05, timeout_s=1.0)
        reporter.start()
        try:

            async def _measure_hot_path() -> tuple[int, float]:
                warm_status, _ = await _asgi_request(
                    app, "GET", "/users/safe", query={"name": "alice"}
                )
                assert warm_status == 200
                t0 = time.perf_counter()
                status_code, _ = await _asgi_request(
                    app, "GET", "/users/search", query={"name": "' OR '1'='1"}
                )
                return status_code, (time.perf_counter() - t0) * 1000.0

            status, elapsed_ms = asyncio.run(_measure_hot_path())
            assert status == 403
            # Hot path must remain fast regardless of Zasp server hanging.
            assert elapsed_ms < 200.0, f"request took {elapsed_ms:.1f}ms while server hung"
        finally:
            reporter.stop()


def test_python_reporter_retries_on_429_and_503_and_never_logs_token(
    monkeypatch: Any,
    caplog: Any,
) -> None:
    token = "zasp_super_secret_token_never_log_777"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        mock_zasp.state.set_fault(
            "/api/v1/firewall/events",
            FaultConfig(status=429, retry_after=0, remaining=1),
        )
        monkeypatch.setenv("ZASP_URL", mock_zasp.url)
        monkeypatch.setenv("ZASP_TOKEN", token)

        runtime = get_runtime()
        runtime.stop_reporter()
        _drain_all_events(runtime)
        runtime.reload_env_config()

        app = create_app()
        runtime.stop_reporter()
        reporter = EventReporter(
            runtime,
            flush_interval_s=0.05,
            base_backoff_s=0.05,
            max_backoff_s=0.2,
        )
        with caplog.at_level(logging.DEBUG, logger="zasp_firewall"):
            reporter.start()
            try:
                status, _ = asyncio.run(
                    _asgi_request(app, "GET", "/users/search", query={"name": "' OR '1'='1"})
                )
                assert status == 403
                reporter.notify()
                _wait_for_events(mock_zasp, 1, timeout_s=5.0)
                assert len(mock_zasp.state.events) == 1

                # Now inject a 503 failure that recovers on the next attempt.
                mock_zasp.state.set_fault(
                    "/api/v1/firewall/events",
                    FaultConfig(status=503, remaining=1),
                )
                status2, _ = asyncio.run(
                    _asgi_request(
                        app,
                        "POST",
                        "/orders/search",
                        json_body={"filters": {"name": "' UNION SELECT 1,2 --"}},
                    )
                )
                assert status2 == 403
                reporter.notify()
                _wait_for_events(mock_zasp, 2, timeout_s=5.0)
                assert len(mock_zasp.state.events) == 2
            finally:
                reporter.stop()

        all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert token not in all_logs


def test_python_reporter_makes_zero_connections_when_unconfigured(
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("ZASP_URL", raising=False)
    monkeypatch.delenv("ZASP_TOKEN", raising=False)

    runtime = get_runtime()
    runtime.drain_event_batch(1000)
    runtime.reload_env_config()

    reporter = EventReporter(runtime, flush_interval_s=0.05)
    assert reporter.is_configured() is False
    assert reporter.flush_once() is False
