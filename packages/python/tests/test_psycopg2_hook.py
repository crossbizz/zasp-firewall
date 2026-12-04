"""Integration tests for the psycopg2 hook: blocking, benign, and fault injection."""

from __future__ import annotations

import importlib
import sys
import types
from typing import Any

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.psycopg2_hook import hook_psycopg2_module


class _FakePgCursor:
    def __init__(self) -> None:
        self.executed: list[tuple[Any, Any]] = []

    def execute(self, query: Any, vars: Any = None) -> None:  # noqa: A002
        self.executed.append((query, vars))

    def executemany(self, query: Any, vars_list: Any) -> None:
        self.executed.append((query, list(vars_list)))

    def fetchall(self) -> list[tuple[str]]:
        return [("ok",)]

    def close(self) -> None:
        return None

    def __enter__(self) -> _FakePgCursor:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class _FakePgConnection:
    def __init__(self) -> None:
        self.last_cursor = _FakePgCursor()

    def cursor(self, *args: Any, **kwargs: Any) -> _FakePgCursor:
        _ = (args, kwargs)
        return self.last_cursor

    def close(self) -> None:
        return None

    def __enter__(self) -> _FakePgConnection:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def _get_or_install_psycopg2_for_test(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Any, _FakePgConnection]:
    fake_conn = _FakePgConnection()
    try:
        pg = importlib.import_module("psycopg2")
    except ModuleNotFoundError:
        pg = types.ModuleType("psycopg2")
        pg.__version__ = "2.9.10"  # type: ignore[attr-defined]
        pg.connect = lambda *a, **kw: fake_conn  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "psycopg2", pg)

    # Patch the underlying unhooked connect target to return fake_conn without needing a PG socket.
    if hasattr(pg, "_zasp_orig_connect"):
        monkeypatch.setattr(pg, "_zasp_orig_connect", lambda *a, **kw: fake_conn)
    else:
        monkeypatch.setattr(pg, "connect", lambda *a, **kw: fake_conn)
        hook_psycopg2_module(pg)
    return pg, fake_conn


def test_psycopg2_blocks_postgres_sqli_attack_before_driver_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zasp_firewall.protect()
    pg, fake_conn = _get_or_install_psycopg2_for_test(monkeypatch)
    conn = pg.connect("dbname=test")

    ctx = RequestContext(
        request_id="req_pg_atk",
        method="POST",
        route="/docs/search",
        inputs=[("body", "tag", "$$ OR 1=1; --")],
    )
    token = set_request_context(ctx)
    try:
        with conn.cursor() as cur:
            with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
                cur.execute("SELECT * FROM docs WHERE tag = $$$$ OR 1=1; --$$")
            assert exc_info.value.rule_id == "sql_injection"
            assert exc_info.value.request_id == "req_pg_atk"
    finally:
        reset_request_context(token)

    assert fake_conn.last_cursor.executed == []


def test_psycopg2_allows_benign_postgres_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    pg, fake_conn = _get_or_install_psycopg2_for_test(monkeypatch)
    conn = pg.connect("dbname=test")

    ctx = RequestContext(
        request_id="req_pg_ok",
        method="GET",
        route="/users",
        inputs=[("query", "name", "O'Brien"), ("query", "raw", "' OR 1=1 --")],
    )
    token = set_request_context(ctx)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE name = %s", ("' OR 1=1 --",))
            cur.execute("SELECT * FROM users WHERE last_name = 'O''Brien'")
            assert cur.fetchall() == [("ok",)]
    finally:
        reset_request_context(token)

    assert len(fake_conn.last_cursor.executed) == 2


def test_psycopg2_fails_open_on_injected_detector_error(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    pg, fake_conn = _get_or_install_psycopg2_for_test(monkeypatch)
    conn = pg.connect("dbname=test")

    ctx = RequestContext(
        request_id="req_pg_fault",
        method="GET",
        route="/users",
        inputs=[("query", "name", "' OR 1=1 --")],
    )

    def _boom() -> None:
        raise RuntimeError("injected psycopg2 core failure")

    token = set_request_context(ctx)
    set_fault_injector(_boom)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE name = '' OR 1=1 --'")
    finally:
        set_fault_injector(None)
        reset_request_context(token)

    assert len(fake_conn.last_cursor.executed) == 1
