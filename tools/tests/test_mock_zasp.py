"""Tests for the mock Zasp platform server (endpoints, faults, canaries)."""

from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.request
from typing import Any

import pytest

from tools.mock_zasp import FaultConfig, MockZaspServer

TEST_TOKEN = "zasp_sensor_v1.test_token_0001"


def _request(
    base_url: str,
    method: str,
    path: str,
    *,
    token: str | None = TEST_TOKEN,
    body: dict[str, Any] | bytes | None = None,
    gzip_body: bool = False,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers: dict[str, str] = {}
    if token is not None:
        req_headers["Authorization"] = f"Bearer {token}"
    if headers:
        req_headers.update(headers)

    raw_body: bytes | None = None
    if isinstance(body, dict):
        raw_body = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        raw_body = body
        req_headers.setdefault("Content-Type", "application/json")

    if raw_body is not None and gzip_body:
        raw_body = gzip.compress(raw_body)
        req_headers["Content-Encoding"] = "gzip"

    req = urllib.request.Request(
        f"{base_url}{path}",
        data=raw_body,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def _sample_event(event_id: str = "0193a7c2-0000-7000-8000-000000000001") -> dict[str, Any]:
    return {
        "event_id": event_id,
        "at": "2026-12-03T14:40:00.123Z",
        "rule_id": "sql_injection",
        "category": "injection",
        "severity": "critical",
        "action": "block",
        "policy_version": 1,
        "sink": {"kind": "sql", "package": "psycopg2", "operation": "cursor.execute"},
        "input": {"source": "body", "path": "filters.name"},
        "payload": {"bytes": 120, "sha256": "a" * 64},
    }


def _sample_events_batch(*events: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "zasp.firewall.events/v1",
        "instance_id": "inst-001",
        "events": list(events),
    }


def _sample_heartbeat() -> dict[str, Any]:
    return {
        "schema": "zasp.firewall.heartbeat/v1",
        "instance_id": "inst-001",
        "service": "checkout-api",
        "agent": {"language": "python", "version": "0.1.0", "core_version": "0.1.0"},
        "runtime": {"name": "cpython", "version": "3.13.0", "os": "darwin", "arch": "arm64"},
        "mode": "block",
        "hooks": [{"package": "psycopg2", "version": "2.9.10", "state": "active"}],
        "window": {"from": "2026-12-03T14:39:00Z", "to": "2026-12-03T14:40:00Z"},
        "stats": {
            "requests": 100,
            "sinks": [
                {
                    "kind": "sql",
                    "calls": 50,
                    "checked": 10,
                    "detected": 1,
                    "blocked": 1,
                    "check_latency_us": {"p50": 5, "p99": 22, "max": 40},
                }
            ],
            "events_dropped": 0,
            "internal_errors": 0,
            "checks_timed_out": 0,
        },
    }


def _sample_inventory() -> dict[str, Any]:
    return {
        "schema": "zasp.firewall.inventory/v1",
        "instance_id": "inst-001",
        "service": "checkout-api",
        "agent_id": "checkout-agent",
        "models": [{"provider": "openai", "model": "gpt-4.1"}],
        "mcp_servers": [
            {"identity": "shell-mcp", "transport": "stdio", "tools": ["exec_shell", "read_file"]}
        ],
    }


@pytest.fixture()
def mock_server() -> MockZaspServer:
    with MockZaspServer(valid_tokens={TEST_TOKEN}) as srv:
        yield srv


def test_auth_401_on_missing_or_wrong_token(mock_server: MockZaspServer) -> None:
    status_missing, _, body_missing = _request(
        mock_server.url, "GET", "/api/v1/firewall/config", token=None
    )
    assert status_missing == 401
    err = json.loads(body_missing)
    assert err["code"] == "unauthorized"
    assert err["retryable"] is False

    status_bad, _, _ = _request(
        mock_server.url, "GET", "/api/v1/firewall/config", token="wrong-token"
    )
    assert status_bad == 401


def test_config_200_and_304_etag_flow(mock_server: MockZaspServer) -> None:
    status, headers, body = _request(mock_server.url, "GET", "/api/v1/firewall/config")
    assert status == 200
    etag = headers.get("ETag")
    assert etag is not None
    cfg = json.loads(body)
    assert cfg["schema"] == "zasp.firewall.config/v1"

    status_304, headers_304, body_304 = _request(
        mock_server.url,
        "GET",
        "/api/v1/firewall/config",
        headers={"If-None-Match": etag},
    )
    assert status_304 == 304
    assert headers_304.get("ETag") == etag
    assert body_304 == b""

    mock_server.state.bump_config_version()
    status_after, headers_after, _ = _request(
        mock_server.url,
        "GET",
        "/api/v1/firewall/config",
        headers={"If-None-Match": etag},
    )
    assert status_after == 200
    assert headers_after.get("ETag") != etag


def test_events_gzip_idempotency_and_partial_rejection(mock_server: MockZaspServer) -> None:
    ev_ok = _sample_event("0193a7c2-0000-7000-8000-000000000010")
    ev_bad = _sample_event("0193a7c2-0000-7000-8000-000000000011")
    ev_bad["action"] = "invalid_action"

    status, _, body = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(ev_ok, ev_bad),
        gzip_body=True,
    )
    assert status == 202
    data = json.loads(body)
    assert data["accepted"] == 1
    assert len(data["rejected"]) == 1
    assert data["rejected"][0]["event_id"] == "0193a7c2-0000-7000-8000-000000000011"

    # Re-sending the same accepted event_id is idempotent
    status2, _, body2 = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(ev_ok),
    )
    assert status2 == 202
    data2 = json.loads(body2)
    assert data2["accepted"] == 0
    assert data2["duplicates"] == 1
    assert len(mock_server.state.events) == 1


def test_heartbeat_and_inventory_200(mock_server: MockZaspServer) -> None:
    st_hb, _, body_hb = _request(
        mock_server.url, "POST", "/api/v1/firewall/heartbeat", body=_sample_heartbeat()
    )
    assert st_hb == 200
    hb_resp = json.loads(body_hb)
    assert hb_resp["ok"] is True
    assert hb_resp["config_etag"] == mock_server.state.config_etag

    st_inv, _, body_inv = _request(
        mock_server.url, "POST", "/api/v1/firewall/inventory", body=_sample_inventory()
    )
    assert st_inv == 200
    assert json.loads(body_inv)["ok"] is True
    assert len(mock_server.state.heartbeats) == 1
    assert len(mock_server.state.inventories) == 1


@pytest.mark.parametrize(
    "path,expected_key",
    [
        ("/api/v1/guardrails/policy", "rules"),
        ("/api/v1/mcp-registry", "servers"),
        ("/api/v1/gateway/policy", "denied_tool_risks"),
        ("/api/v1/policies", "policies"),
        ("/api/v1/sensors/sensor-123/coverage", "capabilities"),
    ],
)
def test_five_existing_read_endpoints_return_200(
    mock_server: MockZaspServer, path: str, expected_key: str
) -> None:
    status, _, body = _request(mock_server.url, "GET", path)
    assert status == 200
    data = json.loads(body)
    assert expected_key in data


def test_fault_injection_429_and_5xx(mock_server: MockZaspServer) -> None:
    mock_server.state.set_fault(
        "/api/v1/firewall/events",
        FaultConfig(status=429, retry_after=12, remaining=1),
    )
    st_429, headers_429, body_429 = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(_sample_event()),
    )
    assert st_429 == 429
    assert headers_429.get("Retry-After") == "12"
    assert json.loads(body_429)["retryable"] is True

    # Next call recovers because remaining=1 was consumed
    st_ok, _, _ = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(_sample_event()),
    )
    assert st_ok == 202

    mock_server.state.set_fault("/api/v1/firewall/heartbeat", FaultConfig(status=503))
    st_503, _, body_503 = _request(
        mock_server.url, "POST", "/api/v1/firewall/heartbeat", body=_sample_heartbeat()
    )
    assert st_503 == 503
    assert json.loads(body_503)["retryable"] is True


def test_fault_injection_slow_response(mock_server: MockZaspServer) -> None:
    mock_server.state.set_fault("/api/v1/firewall/config", FaultConfig(delay_ms=150))
    started = time.monotonic()
    status, _, _ = _request(mock_server.url, "GET", "/api/v1/firewall/config")
    elapsed_ms = (time.monotonic() - started) * 1000
    assert status == 200
    assert elapsed_ms >= 130


def test_canary_scanner_rejects_plain_and_gzip_payloads(mock_server: MockZaspServer) -> None:
    canary_value = "ZASP_CANARY_SSN_999-00-1234"
    mock_server.state.canary_scanner.add_canary("test_ssn", canary_value)

    ev = _sample_event("0193a7c2-0000-7000-8000-000000000099")
    ev["request"] = {"route": f"/users/{canary_value}"}

    status_plain, _, body_plain = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(ev),
    )
    assert status_plain == 422
    assert json.loads(body_plain)["code"] == "canary_detected"

    status_gz, _, body_gz = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(ev),
        gzip_body=True,
    )
    assert status_gz == 422
    assert json.loads(body_gz)["code"] == "canary_detected"
    assert len(mock_server.state.canary_hits) == 2


def test_metadata_only_rejects_evidence_snippet(mock_server: MockZaspServer) -> None:
    ev = _sample_event("0193a7c2-0000-7000-8000-000000000077")
    ev["evidence"] = {"snippet": "WHERE name = '[INPUT]'", "truncated": False}
    status, _, body = _request(
        mock_server.url,
        "POST",
        "/api/v1/firewall/events",
        body=_sample_events_batch(ev),
    )
    assert status == 202
    data = json.loads(body)
    assert data["accepted"] == 0
    assert data["rejected"][0]["code"] == "evidence_disallowed"


def test_malformed_body_fault_and_mock_control_endpoints(mock_server: MockZaspServer) -> None:
    st_set, _, _ = _request(
        mock_server.url,
        "POST",
        "/_mock/faults",
        token=None,
        body={"path": "/api/v1/firewall/config", "malformed_body": True, "remaining": 1},
    )
    assert st_set == 200

    st_bad, _, raw_bad = _request(mock_server.url, "GET", "/api/v1/firewall/config")
    assert st_bad == 200
    with pytest.raises(json.JSONDecodeError):
        json.loads(raw_bad)

    st_state, _, state_body = _request(mock_server.url, "GET", "/_mock/state", token=None)
    assert st_state == 200
    assert "canary_hits" in json.loads(state_body)

    st_reset, _, _ = _request(mock_server.url, "POST", "/_mock/reset", token=None, body={})
    assert st_reset == 200
