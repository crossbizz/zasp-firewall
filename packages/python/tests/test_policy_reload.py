"""Task 6.1 tests: local TOML policy file, live reload on change, invalid rejection."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.policy_watcher import PolicyWatcher
from zasp_firewall.runtime import get_runtime


def _run_sqli_check(conn: sqlite3.Connection, payload: str) -> None:
    ctx = RequestContext(method="GET", route="/users/search")
    ctx.add_input("query", "name", payload)
    token = set_request_context(ctx)
    try:
        conn.execute(f"SELECT name FROM users WHERE name = '{payload}'").fetchall()
    finally:
        reset_request_context(token)


def test_policy_file_live_reload_block_monitor_invalid_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_path = tmp_path / "zasp-firewall.toml"
    policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")

    monkeypatch.setenv("ZASP_FIREWALL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("ZASP_POLICY_POLL_INTERVAL_MS", "30")
    monkeypatch.delenv("ZASP_URL", raising=False)
    monkeypatch.delenv("ZASP_TOKEN", raising=False)
    monkeypatch.delenv("ZASP_FIREWALL_MODE", raising=False)

    zasp_firewall.protect()
    rt = get_runtime()
    rt.reload_env_config()
    rt.start_policy_watcher()

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice')")
    attack = "' OR '1'='1"

    try:
        # 1. Initial block mode blocks SQLi.
        with pytest.raises(FirewallBlockedError):
            _run_sqli_check(conn, attack)
        assert rt.policy_last_error is None
        assert rt.policy_source.endswith("zasp-firewall.toml")

        # 2. Live edit to monitor mode takes effect without restart.
        policy_path.write_text('[firewall]\nmode = "monitor"\n', encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and rt.effective_mode != "monitor":
            time.sleep(0.02)
        assert rt.effective_mode == "monitor"
        _run_sqli_check(conn, attack)

        # 3. Write invalid TOML -> rejected cleanly, previous `monitor` policy preserved!
        prev_errors = rt.policy_error_count
        policy_path.write_text('[firewall]\nmode = "bogus_invalid_mode"\n', encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and rt.policy_error_count == prev_errors:
            time.sleep(0.02)
        assert rt.policy_error_count > prev_errors
        assert rt.policy_last_error is not None
        assert rt.effective_mode == "monitor"
        _run_sqli_check(conn, attack)

        # 4. Fix policy file back to block mode -> blocks again and clears error.
        policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and rt.effective_mode != "block":
            time.sleep(0.02)
        assert rt.effective_mode == "block"
        assert rt.policy_last_error is None
        with pytest.raises(FirewallBlockedError):
            _run_sqli_check(conn, attack)
    finally:
        rt.stop_policy_watcher()
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)
        rt.reload_env_config()


def test_invalid_startup_policy_file_keeps_built_in_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_path = tmp_path / "broken.toml"
    policy_path.write_text("[firewall\nmode = 'broken'\n", encoding="utf-8")

    monkeypatch.setenv("ZASP_FIREWALL_POLICY_FILE", str(policy_path))
    monkeypatch.delenv("ZASP_FIREWALL_MODE", raising=False)

    zasp_firewall.protect()
    rt = get_runtime()
    rt.reload_env_config()
    try:
        # Built-in defaults stay active (block) despite invalid file on disk.
        assert rt.effective_mode == "block"
        assert rt.policy_last_error is not None
        assert rt.policy_error_count >= 1

        watcher = PolicyWatcher(rt, policy_path, poll_interval_s=0.05)
        assert watcher.check_once() is False
    finally:
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)
        rt.reload_env_config()
