"""Integration tests for opt-in remote policy polling (`GET /api/v1/firewall/config`)."""

from __future__ import annotations

import logging
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.mock_zasp.server import MockZaspServer  # noqa: E402
from tools.mock_zasp.state import FaultConfig  # noqa: E402

from zasp_firewall.api import protect, shutdown  # noqa: E402
from zasp_firewall.remote_policy import RemotePolicyPoller  # noqa: E402
from zasp_firewall.runtime import get_runtime, reset_runtime  # noqa: E402

SECRET_TOKEN = "zasp_test_remote_secret_token_93"


def _set_mock_config(mock: MockZaspServer, **updates: object) -> str:
    with mock.state._lock:
        for k, v in updates.items():
            mock.state.config[k] = v
        mock.state.config["version"] = int(mock.state.config.get("version", 0)) + 1
    return mock.state.config_etag


@pytest.fixture(autouse=True)
def _clean_runtime(monkeypatch: pytest.MonkeyPatch):
    for key in (
        "ZASP_URL",
        "ZASP_TOKEN",
        "ZASP_FIREWALL_REMOTE_POLICY",
        "ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS",
        "ZASP_FIREWALL_MODE",
        "ZASP_FIREWALL_DISABLED",
        "ZASP_FIREWALL_POLICY_FILE",
    ):
        monkeypatch.delenv(key, raising=False)
    reset_runtime()
    yield
    shutdown(timeout_ms=250.0)
    reset_runtime()


def test_remote_policy_200_etag_304_and_kill_switch():
    with MockZaspServer(valid_tokens={SECRET_TOKEN}) as mock:
        # Start with sql_injection in monitor mode on the remote server.
        _set_mock_config(
            mock,
            enabled=True,
            kill_switch=False,
            default_mode="block",
            rules={
                "sql_injection": {"mode": "monitor", "failure_mode": "open"},
                "shell_injection": {"mode": "block", "failure_mode": "open"},
            },
        )
        runtime = get_runtime()
        poller = RemotePolicyPoller(
            runtime,
            base_url=mock.url,
            token=SECRET_TOKEN,
            interval_s=30.0,
            timeout_s=2.0,
        )

        # 1. Initial poll returns 200 OK + ETag and applies live rule mode change.
        res1 = poller.poll_once()
        assert res1.status == "applied"
        assert res1.http_status == 200
        assert res1.etag == mock.state.config_etag
        assert runtime.policy_source == "remote"
        assert runtime.config_etag == res1.etag
        reloads_after_first = runtime.policy_reload_count

        eng = runtime.engine
        assert eng is not None
        action, rule_id, _ = eng.check_raw(
            ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
        )
        assert action == "monitor"
        assert rule_id == "sql_injection"

        # 2. Second poll sends If-None-Match and receives 304 with zero config churn.
        res2 = poller.poll_once()
        assert res2.status == "not_modified"
        assert res2.http_status == 304
        assert runtime.policy_reload_count == reloads_after_first
        assert mock.state.config_304_count >= 1

        # 3. Remote update switches sql_injection back to block.
        _set_mock_config(
            mock,
            enabled=True,
            kill_switch=False,
            rules={"sql_injection": {"mode": "block", "failure_mode": "open"}},
        )
        res3 = poller.poll_once()
        assert res3.status == "applied"
        assert runtime.policy_reload_count == reloads_after_first + 1
        action, _, _ = eng.check_raw(
            ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
        )
        assert action == "block"

        # 4. Remote kill_switch: true disables enforcement immediately.
        _set_mock_config(mock, kill_switch=True, enabled=True)
        res4 = poller.poll_once()
        assert res4.status == "applied"
        assert runtime.is_kill_switched() is True
        assert runtime.effective_mode == "off"
        action, _, _ = eng.check_raw(
            ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
        )
        assert action == "allow"

        # 5. Remote kill_switch: false re-enables blocking immediately.
        _set_mock_config(mock, kill_switch=False, enabled=True)
        res5 = poller.poll_once()
        assert res5.status == "applied"
        assert runtime.is_kill_switched() is False
        assert runtime.effective_mode == "block"
        action, _, _ = eng.check_raw(
            ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
        )
        assert action == "block"


def test_remote_policy_faults_preserve_previous_policy_and_never_leak_token(
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.DEBUG, logger="zasp_firewall")
    with MockZaspServer(valid_tokens={SECRET_TOKEN}) as mock:
        _set_mock_config(
            mock,
            enabled=True,
            kill_switch=False,
            rules={"sql_injection": {"mode": "block", "failure_mode": "open"}},
        )
        runtime = get_runtime()
        poller = RemotePolicyPoller(
            runtime,
            base_url=mock.url,
            token=SECRET_TOKEN,
            interval_s=30.0,
            timeout_s=1.0,
        )
        assert poller.poll_once().status == "applied"
        prev_etag = runtime.config_etag
        prev_reloads = runtime.policy_reload_count
        eng = runtime.engine
        assert eng is not None

        # 503 server error
        mock.state.set_fault("/api/v1/firewall/config", FaultConfig(status=503, remaining=1))
        r503 = poller.poll_once()
        assert r503.status == "error"
        assert r503.http_status == 503
        assert runtime.config_etag == prev_etag
        assert runtime.policy_reload_count == prev_reloads
        assert (
            eng.check_raw(
                ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
            )[0]
            == "block"
        )

        # 429 rate-limited with Retry-After
        mock.state.set_fault(
            "/api/v1/firewall/config", FaultConfig(status=429, retry_after=2, remaining=1)
        )
        r429 = poller.poll_once()
        assert r429.status == "error"
        assert r429.http_status == 429
        assert r429.retry_after_s == pytest.approx(2.0)
        assert runtime.policy_reload_count == prev_reloads

        # Malformed JSON response body
        mock.state.set_fault(
            "/api/v1/firewall/config", FaultConfig(malformed_body=True, remaining=1)
        )
        rmal = poller.poll_once()
        assert rmal.status == "error"
        assert runtime.config_etag == prev_etag
        assert runtime.policy_reload_count == prev_reloads

        # Unauthorized (401)
        bad_poller = RemotePolicyPoller(
            runtime,
            base_url=mock.url,
            token="wrong_token_never_leak",
            interval_s=30.0,
            timeout_s=1.0,
        )
        r401 = bad_poller.poll_once()
        assert r401.status == "error"
        assert r401.http_status == 401
        assert runtime.config_etag == prev_etag

        # Unreachable server
        dead_poller = RemotePolicyPoller(
            runtime,
            base_url="http://127.0.0.1:1",
            token=SECRET_TOKEN,
            interval_s=30.0,
            timeout_s=0.5,
        )
        rdead = dead_poller.poll_once()
        assert rdead.status == "error"
        assert (
            eng.check_raw(
                ["1 OR 1=1"], "sql", "SELECT * FROM users WHERE id = 1 OR 1=1", "postgres"
            )[0]
            == "block"
        )

    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert SECRET_TOKEN not in combined_logs
    assert "wrong_token_never_leak" not in combined_logs


def test_remote_policy_strictly_opt_in_and_background_poller_works(
    monkeypatch: pytest.MonkeyPatch,
):
    # Standalone app (no ZASP_URL/ZASP_TOKEN) makes 0 config polls.
    protect()
    rt = get_runtime()
    assert rt._remote_policy_poller is None
    shutdown(timeout_ms=250.0)
    reset_runtime()

    with MockZaspServer(valid_tokens={SECRET_TOKEN}) as mock:
        # ZASP_URL + ZASP_TOKEN WITHOUT opt-in flag still makes 0 config polls.
        monkeypatch.setenv("ZASP_URL", mock.url)
        monkeypatch.setenv("ZASP_TOKEN", SECRET_TOKEN)
        protect()
        time.sleep(0.1)
        assert mock.state.config_requests == 0
        shutdown(timeout_ms=250.0)
        reset_runtime()

        # Opt-in via ZASP_FIREWALL_REMOTE_POLICY=1 polls live in background.
        _set_mock_config(mock, kill_switch=True, enabled=True)
        monkeypatch.setenv("ZASP_FIREWALL_REMOTE_POLICY", "1")
        monkeypatch.setenv("ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS", "50")
        protect()

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not get_runtime().is_kill_switched():
            time.sleep(0.02)

        assert get_runtime().is_kill_switched() is True
        assert mock.state.config_requests >= 1
        shutdown(timeout_ms=250.0)
