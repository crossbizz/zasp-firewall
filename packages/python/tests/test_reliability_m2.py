"""Tests for Task 2.6: deadline, per-hook circuit breaker, kill switch, version table, fork."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import time
import types
from typing import Any

import pytest

import zasp_firewall
from zasp_firewall.circuit_breaker import HookCircuitBreaker
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.compatibility import (
    HOOK_COMPATIBILITY_TABLE,
    check_hook_compatibility,
    parse_version,
)
from zasp_firewall.hooks.psycopg2_hook import hook_psycopg2_module
from zasp_firewall.hooks.psycopg_hook import hook_psycopg_module
from zasp_firewall.runtime import get_runtime


def _reset_runtime_state() -> None:
    runtime = get_runtime()
    set_fault_injector(None)
    runtime.set_kill_switch(False)
    runtime.reset_circuit_breaker()
    runtime.set_check_deadline_ms(5.0)
    runtime.reload_env_config()


def test_check_deadline_exceeded_fails_open_and_counts_timeout() -> None:
    zasp_firewall.protect()
    _reset_runtime_state()
    runtime = get_runtime()
    before_timeouts = runtime.checks_timed_out

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (name TEXT)")
    conn.execute("INSERT INTO t (name) VALUES ('alice')")

    # Set a tight 2ms deadline and inject a 12ms stall inside the check path.
    runtime.set_check_deadline_ms(2.0)

    def _slow_check() -> None:
        time.sleep(0.012)

    ctx = RequestContext(
        request_id="req_deadline_1",
        method="GET",
        route="/t",
        inputs=[("query", "name", "' OR '1'='1")],
    )
    token = set_request_context(ctx)
    set_fault_injector(_slow_check)
    try:
        rows = conn.execute("SELECT name FROM t WHERE name = '' OR '1'='1'").fetchall()
        assert rows == [("alice",)]
        assert runtime.checks_timed_out == before_timeouts + 1
    finally:
        set_fault_injector(None)
        reset_request_context(token)
        _reset_runtime_state()
        conn.close()


def test_per_hook_circuit_breaker_disables_failing_hook_only() -> None:
    zasp_firewall.protect()
    _reset_runtime_state()
    runtime = get_runtime()

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (name TEXT)")
    conn.execute("INSERT INTO items (name) VALUES ('ok')")

    def _boom() -> None:
        raise RuntimeError("injected sqlite3 fault")

    ctx = RequestContext(
        request_id="req_cb_1",
        method="GET",
        route="/cb",
        inputs=[
            ("query", "name", "' OR '1'='1"),
            ("query", "cmd", "&& id"),
        ],
    )
    token = set_request_context(ctx)
    set_fault_injector(_boom)
    try:
        # 5 consecutive internal errors on sqlite3 must trip ONLY sqlite3's breaker.
        for _ in range(5):
            rows = conn.execute("SELECT name FROM items WHERE name = '' OR '1'='1'").fetchall()
            assert rows == [("ok",)]
    finally:
        set_fault_injector(None)

    try:
        assert runtime.is_hook_disabled("sqlite3")
        statuses = {h["package"]: h for h in runtime.get_hook_statuses()}
        assert statuses["sqlite3"]["state"] == "disabled_errors"

        # Now without any fault injector, sqlite3 remains bypassed (circuit open).
        rows = conn.execute("SELECT name FROM items WHERE name = '' OR '1'='1'").fetchall()
        assert rows == [("ok",)]

        # Meanwhile, other hooks (subprocess) MUST remain active and still block attacks!
        assert not runtime.is_hook_disabled("subprocess")
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            subprocess.run("echo hello && id", shell=True, check=False)
        assert exc_info.value.rule_id == "shell_injection"
    finally:
        reset_request_context(token)
        _reset_runtime_state()
        conn.close()


def test_circuit_breaker_cooldown_and_window() -> None:
    cb = HookCircuitBreaker(failure_threshold=3, window_seconds=60.0, cooldown_seconds=10.0)
    assert not cb.is_open("pg", now=100.0)
    assert not cb.record_failure("pg", now=100.0)
    assert not cb.record_failure("pg", now=101.0)
    assert cb.record_failure("pg", now=102.0)  # 3rd trips circuit
    assert cb.is_open("pg", now=105.0)
    assert "pg" in cb.disabled_hooks(now=105.0)
    # After cooldown expires, circuit automatically closes.
    assert not cb.is_open("pg", now=113.0)
    assert cb.disabled_hooks(now=113.0) == []


def test_kill_switch_via_live_config_and_env_bypasses_and_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zasp_firewall.protect()
    _reset_runtime_state()
    runtime = get_runtime()

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")

    ctx = RequestContext(
        request_id="req_ks_1",
        method="GET",
        route="/users",
        inputs=[("query", "name", "' OR '1'='1")],
    )
    token = set_request_context(ctx)
    try:
        # Active mode blocks.
        with pytest.raises(zasp_firewall.FirewallBlockedError):
            conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'")

        # 1. Live config swap with kill_switch=true immediately bypasses blocking.
        kill_cfg = json.dumps(
            {
                "schema": "zasp.firewall.config/v1",
                "version": 50,
                "enabled": True,
                "kill_switch": True,
                "default_mode": "block",
                "rules": {"sql_injection": {"mode": "block"}},
            }
        )
        assert runtime.swap_config_json(kill_cfg) == 50
        assert runtime.is_kill_switched()
        assert conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'").fetchall() == [
            ("alice",)
        ]

        # 2. Invalid config swap must be rejected cleanly without clobbering kill_switch state.
        with pytest.raises(ValueError):
            runtime.swap_config_json("{not valid json")
        assert runtime.is_kill_switched()

        # 3. Live config swap turning kill_switch=false resumes blocking.
        active_cfg = json.dumps(
            {
                "schema": "zasp.firewall.config/v1",
                "version": 51,
                "enabled": True,
                "kill_switch": False,
                "default_mode": "block",
                "rules": {"sql_injection": {"mode": "block"}},
            }
        )
        assert runtime.swap_config_json(active_cfg) == 51
        assert not runtime.is_kill_switched()
        with pytest.raises(zasp_firewall.FirewallBlockedError):
            conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'")

        # 4. ZASP_FIREWALL_MODE=off also activates kill switch.
        monkeypatch.setenv("ZASP_FIREWALL_MODE", "off")
        runtime.reload_env_config()
        assert runtime.is_kill_switched()
        assert conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'").fetchall() == [
            ("alice",)
        ]
    finally:
        monkeypatch.delenv("ZASP_FIREWALL_MODE", raising=False)
        reset_request_context(token)
        _reset_runtime_state()
        conn.close()


def test_unsupported_driver_version_is_left_unhooked_and_reported() -> None:
    zasp_firewall.protect()
    _reset_runtime_state()
    runtime = get_runtime()

    assert "psycopg2" in HOOK_COMPATIBILITY_TABLE
    assert parse_version("2.9.13 (dt dec pq3 ext lo64)") == (2, 9, 13)

    # Create a fake psycopg2 module claiming unsupported major version 9.0.0.
    fake_pg2 = types.ModuleType("psycopg2_unsupported_test")
    fake_pg2.__version__ = "9.0.0"  # type: ignore[attr-defined]

    def _orig_connect(*args: Any, **kwargs: Any) -> str:
        _ = (args, kwargs)
        return "raw-conn"

    fake_pg2.connect = _orig_connect  # type: ignore[attr-defined]

    hook_psycopg2_module(fake_pg2)

    # Must NOT monkey-patch connect() or mark as hooked!
    assert fake_pg2.connect is _orig_connect
    assert not getattr(fake_pg2, "_zasp_psycopg2_hooked", False)

    statuses = {h["package"]: h for h in runtime.get_hook_statuses()}
    assert statuses["psycopg2"]["state"] == "unsupported_version"
    assert statuses["psycopg2"]["version"] == "9.0.0"

    # Same check for psycopg v1.5.0 (below supported >=3.1.0,<4.0.0).
    fake_pg3 = types.ModuleType("psycopg_unsupported_test")
    fake_pg3.__version__ = "1.5.0"  # type: ignore[attr-defined]

    class _FakeCursor:
        def execute(self, q: str) -> str:
            return q

    orig_exec = _FakeCursor.execute
    fake_pg3.Cursor = _FakeCursor  # type: ignore[attr-defined]

    hook_psycopg_module(fake_pg3)
    assert _FakeCursor.execute is orig_exec
    assert not getattr(fake_pg3, "_zasp_psycopg_hooked", False)

    statuses = {h["package"]: h for h in runtime.get_hook_statuses()}
    assert statuses["psycopg"]["state"] == "unsupported_version"
    assert statuses["psycopg"]["version"] == "1.5.0"

    # Re-verify compatibility check helper returns True for a supported version.
    supported, ver = check_hook_compatibility(
        "psycopg2",
        types.SimpleNamespace(__version__="2.9.13 (dt dec pq3 ext lo64)"),  # type: ignore[arg-type]
    )
    assert supported is True
    assert ver == "2.9.13 (dt dec pq3 ext lo64)"
    _reset_runtime_state()


def test_fork_after_protect_survives_without_deadlock() -> None:
    zasp_firewall.protect()
    _reset_runtime_state()
    if not hasattr(os, "fork"):
        return

    pid = os.fork()
    if pid == 0:
        try:
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE f (name TEXT)")
            conn.execute("INSERT INTO f (name) VALUES ('ok')")
            ctx = RequestContext(
                request_id="req_fork_child",
                method="GET",
                route="/fork",
                inputs=[("query", "name", "' OR '1'='1")],
            )
            token = set_request_context(ctx)
            try:
                blocked = False
                try:
                    conn.execute("SELECT name FROM f WHERE name = '' OR '1'='1'")
                except zasp_firewall.FirewallBlockedError:
                    blocked = True
                if not blocked:
                    os._exit(2)
            finally:
                reset_request_context(token)
                conn.close()
            os._exit(0)
        except BaseException:
            os._exit(3)
    else:
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status)
        assert os.WEXITSTATUS(status) == 0
