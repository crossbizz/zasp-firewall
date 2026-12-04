"""Integration tests for the sqlite3 hook: blocking, benign, and fault injection."""

from __future__ import annotations

import sqlite3

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector


def _setup_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    conn.execute("INSERT INTO users (name, role) VALUES ('alice', 'user')")
    conn.execute("INSERT INTO users (name, role) VALUES ('O''Brien', 'admin')")
    conn.commit()
    return conn


def test_sqlite3_blocks_sqli_attack_before_execution() -> None:
    zasp_firewall.protect()
    conn = _setup_db()
    ctx = RequestContext(
        request_id="req_sqlite_atk",
        method="GET",
        route="/users/search",
        inputs=[("query", "name", "' OR '1'='1")],
    )
    token = set_request_context(ctx)
    try:
        cur = conn.cursor()
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            cur.execute("SELECT name, role FROM users WHERE name = '' OR '1'='1'")
        assert exc_info.value.rule_id == "sql_injection"
        assert exc_info.value.request_id == "req_sqlite_atk"

        # Stacked DROP TABLE must also be blocked before touching the database.
        ctx.inputs.append(("body", "cmd", "1; DROP TABLE users; --"))
        with pytest.raises(zasp_firewall.FirewallBlockedError):
            conn.executescript("SELECT * FROM users WHERE id = 1; DROP TABLE users; --")
    finally:
        reset_request_context(token)

    # Confirm the table is completely intact.
    rows = conn.execute("SELECT COUNT(*) FROM users").fetchone()
    assert rows == (2,)
    conn.close()


def test_sqlite3_allows_benign_parameterized_and_escaped_queries() -> None:
    zasp_firewall.protect()
    conn = _setup_db()
    ctx = RequestContext(
        request_id="req_sqlite_ok",
        method="GET",
        route="/users/search",
        inputs=[
            ("query", "name", "O'Brien"),
            ("query", "attack_param", "' OR 1=1 --"),
        ],
    )
    token = set_request_context(ctx)
    try:
        # Parameterized query never blocks even with SQLi-looking input.
        rows_param = conn.execute(
            "SELECT name FROM users WHERE name = ?", ("' OR 1=1 --",)
        ).fetchall()
        assert rows_param == []

        # Escaped apostrophe in single string literal returns the real row.
        rows_escaped = conn.execute(
            "SELECT name, role FROM users WHERE name = 'O''Brien'"
        ).fetchall()
        assert rows_escaped == [("O'Brien", "admin")]
    finally:
        reset_request_context(token)
    conn.close()


def test_sqlite3_hook_fails_open_when_core_raises_unexpected_error() -> None:
    zasp_firewall.protect()
    conn = _setup_db()
    ctx = RequestContext(
        request_id="req_sqlite_fault",
        method="GET",
        route="/users/search",
        inputs=[("query", "name", "' OR '1'='1")],
    )

    def _boom() -> None:
        raise RuntimeError("injected detector panic")

    token = set_request_context(ctx)
    set_fault_injector(_boom)
    try:
        rows = conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'").fetchall()
        assert len(rows) == 2
    finally:
        set_fault_injector(None)
        reset_request_context(token)
    conn.close()
