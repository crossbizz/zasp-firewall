"""Integration tests for psycopg (v3), asyncpg, and pymysql hooks."""

from __future__ import annotations

import asyncio
import types
from typing import Any

import asyncpg
import psycopg
import pymysql
import pymysql.cursors
import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector


class _StubPyMySQLConn:
    encoding = "utf8"

    def __init__(self) -> None:
        self.queries: list[str] = []
        self._result = types.SimpleNamespace(
            affected_rows=1,
            insert_id=0,
            warning_count=0,
            message=None,
            field_count=0,
            description=None,
            rows=(),
            has_next=False,
        )

    def literal(self, obj: Any) -> str:
        if isinstance(obj, str):
            escaped = obj.replace("\\", "\\\\").replace("'", "\\'")
            return f"'{escaped}'"
        return str(obj)

    def escape(self, obj: Any, mapping: Any = None) -> Any:
        _ = mapping
        if isinstance(obj, (tuple, list)):
            return tuple(self.literal(x) for x in obj)
        return self.literal(obj)

    def query(self, sql: str, unbuffered: bool = False) -> int:
        _ = unbuffered
        self.queries.append(sql)
        return 1

    def _affected_rows(self) -> int:
        return 1


def _make_stub_psycopg_cursor(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[str]]:
    executed: list[str] = []
    cur = psycopg.Cursor.__new__(psycopg.Cursor)
    cur._conn = None  # type: ignore[assignment]

    def _orig_exec(self: Any, query: Any, params: Any = None, **kwargs: Any) -> Any:
        _ = (self, params, kwargs)
        executed.append(str(query))
        return self

    monkeypatch.setattr(psycopg.Cursor, "_zasp_orig_execute", _orig_exec, raising=False)
    return cur, executed


def test_psycopg_blocks_postgres_sqli_before_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    cur, executed = _make_stub_psycopg_cursor(monkeypatch)
    ctx = RequestContext(
        request_id="req_psycopg_atk",
        method="POST",
        route="/items",
        inputs=[("body", "tag", "$$ OR 1=1 --")],
    )
    token = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            cur.execute("SELECT * FROM items WHERE tag = $$$$ OR 1=1 --$$")
        assert exc_info.value.rule_id == "sql_injection"
        assert exc_info.value.request_id == "req_psycopg_atk"
    finally:
        reset_request_context(token)
    assert executed == []


def test_psycopg_allows_benign_postgres_query(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    cur, executed = _make_stub_psycopg_cursor(monkeypatch)
    ctx = RequestContext(
        request_id="req_psycopg_ok",
        method="GET",
        route="/items",
        inputs=[("query", "name", "O'Brien")],
    )
    token = set_request_context(ctx)
    try:
        cur.execute("SELECT * FROM items WHERE name = %s", ("O'Brien",))
    finally:
        reset_request_context(token)
    assert len(executed) == 1


def test_psycopg_fails_open_on_injected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    cur, executed = _make_stub_psycopg_cursor(monkeypatch)
    ctx = RequestContext(
        request_id="req_psycopg_fault",
        method="GET",
        route="/items",
        inputs=[("query", "name", "' OR 1=1 --")],
    )
    token = set_request_context(ctx)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("psycopg boom")))
    try:
        cur.execute("SELECT * FROM items WHERE name = '' OR 1=1 --'")
    finally:
        set_fault_injector(None)
        reset_request_context(token)
    assert len(executed) == 1


def _make_stub_asyncpg_conn(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[str]]:
    executed: list[str] = []
    conn = asyncpg.connection.Connection.__new__(asyncpg.connection.Connection)
    conn._aborted = True
    conn._protocol = None

    async def _orig_fetch(self: Any, query: str, *args: Any, **kwargs: Any) -> list[Any]:
        _ = (self, args, kwargs)
        executed.append(query)
        return [{"ok": True}]

    async def _orig_execute(self: Any, query: str, *args: Any, **kwargs: Any) -> str:
        _ = (self, args, kwargs)
        executed.append(query)
        return "SELECT 1"

    monkeypatch.setattr(
        asyncpg.connection.Connection, "_zasp_orig_fetch", _orig_fetch, raising=False
    )
    monkeypatch.setattr(
        asyncpg.connection.Connection, "_zasp_orig_execute", _orig_execute, raising=False
    )
    return conn, executed


def test_asyncpg_blocks_postgres_sqli_before_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    conn, executed = _make_stub_asyncpg_conn(monkeypatch)
    ctx = RequestContext(
        request_id="req_asyncpg_atk",
        method="GET",
        route="/users",
        inputs=[("query", "q", "' UNION SELECT password FROM users --")],
    )

    async def _run() -> None:
        token = set_request_context(ctx)
        try:
            with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
                await conn.fetch(
                    "SELECT name FROM users WHERE q = '' UNION SELECT password FROM users --'"
                )
            assert exc_info.value.rule_id == "sql_injection"
            assert exc_info.value.request_id == "req_asyncpg_atk"
        finally:
            reset_request_context(token)

    asyncio.run(_run())
    assert executed == []


def test_asyncpg_allows_benign_parameterized_query(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    conn, executed = _make_stub_asyncpg_conn(monkeypatch)
    ctx = RequestContext(
        request_id="req_asyncpg_ok",
        method="GET",
        route="/users",
        inputs=[("query", "q", "' OR 1=1 --")],
    )

    async def _run() -> list[Any]:
        token = set_request_context(ctx)
        try:
            return await conn.fetch("SELECT * FROM users WHERE name = $1", "' OR 1=1 --")
        finally:
            reset_request_context(token)

    rows = asyncio.run(_run())
    assert rows == [{"ok": True}]
    assert len(executed) == 1


def test_asyncpg_fails_open_on_injected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    conn, executed = _make_stub_asyncpg_conn(monkeypatch)
    ctx = RequestContext(
        request_id="req_asyncpg_fault",
        method="GET",
        route="/users",
        inputs=[("query", "q", "' OR 1=1 --")],
    )

    async def _run() -> str:
        token = set_request_context(ctx)
        set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("asyncpg boom")))
        try:
            return await conn.execute("SELECT * FROM users WHERE name = '' OR 1=1 --'")
        finally:
            set_fault_injector(None)
            reset_request_context(token)

    res = asyncio.run(_run())
    assert res == "SELECT 1"
    assert len(executed) == 1


def test_pymysql_blocks_mysql_sqli_before_execution() -> None:
    zasp_firewall.protect()
    stub_conn = _StubPyMySQLConn()
    cur = pymysql.cursors.Cursor(stub_conn)  # type: ignore[arg-type]
    ctx = RequestContext(
        request_id="req_pymysql_atk",
        method="GET",
        route="/products",
        inputs=[("query", "name", "' OR 1=1 #")],
    )
    token = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            cur.execute("SELECT * FROM products WHERE name = '' OR 1=1 #'")
        assert exc_info.value.rule_id == "sql_injection"
        assert exc_info.value.request_id == "req_pymysql_atk"
    finally:
        reset_request_context(token)
    assert stub_conn.queries == []


def test_pymysql_allows_benign_mysql_query() -> None:
    zasp_firewall.protect()
    stub_conn = _StubPyMySQLConn()
    cur = pymysql.cursors.Cursor(stub_conn)  # type: ignore[arg-type]
    ctx = RequestContext(
        request_id="req_pymysql_ok",
        method="GET",
        route="/products",
        inputs=[("query", "name", "O'Brien")],
    )
    token = set_request_context(ctx)
    try:
        cur.execute("SELECT * FROM products WHERE name = %s", ("O'Brien",))
    finally:
        reset_request_context(token)
    assert len(stub_conn.queries) == 1


def test_pymysql_fails_open_on_injected_error() -> None:
    zasp_firewall.protect()
    stub_conn = _StubPyMySQLConn()
    cur = pymysql.cursors.Cursor(stub_conn)  # type: ignore[arg-type]
    ctx = RequestContext(
        request_id="req_pymysql_fault",
        method="GET",
        route="/products",
        inputs=[("query", "name", "' OR 1=1 #")],
    )
    token = set_request_context(ctx)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("pymysql boom")))
    try:
        cur.execute("SELECT * FROM products WHERE name = '' OR 1=1 #'")
    finally:
        set_fault_injector(None)
        reset_request_context(token)
    assert len(stub_conn.queries) == 1
