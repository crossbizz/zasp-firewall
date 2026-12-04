"""Integration tests for Task 8.6 Tenant IDOR (SQL AST parser, set_tenant, monitor first)."""

from __future__ import annotations

import sqlite3

from fastapi import FastAPI
from fastapi.testclient import TestClient

import zasp_firewall
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime


def _build_app() -> FastAPI:
    app = FastAPI()
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, total INTEGER)")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, order_id INTEGER, tenant_id TEXT)")
    conn.execute("INSERT INTO orders (id, tenant_id, total) VALUES (1, 'tenant_a', 100)")
    conn.execute("INSERT INTO orders (id, tenant_id, total) VALUES (2, 'tenant_b', 200)")
    conn.execute("INSERT INTO items (id, order_id, tenant_id) VALUES (10, 1, 'tenant_a')")
    conn.execute("INSERT INTO items (id, order_id, tenant_id) VALUES (20, 2, 'tenant_b')")
    conn.commit()

    @app.get("/orders/unsafe")
    def get_unsafe(order_id: int) -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        rows = conn.execute(f"SELECT id, total FROM orders WHERE id = {order_id}").fetchall()
        return {"rows": rows}

    @app.get("/orders/safe")
    def get_safe(order_id: int) -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        rows = conn.execute(
            "SELECT id, total FROM orders WHERE id = ? AND tenant_id = ?",
            (order_id, "tenant_a"),
        ).fetchall()
        return {"rows": rows}

    @app.get("/orders/cross-param")
    def get_cross_param(order_id: int) -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        rows = conn.execute(
            "SELECT id, total FROM orders WHERE id = ? AND tenant_id = ?",
            (order_id, "tenant_b"),
        ).fetchall()
        return {"rows": rows}

    @app.get("/orders/join-unsafe")
    def get_join_unsafe() -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        rows = conn.execute(
            "SELECT o.id, i.id FROM orders o JOIN items i ON o.id = i.order_id "
            "WHERE o.tenant_id = 'tenant_a'"
        ).fetchall()
        return {"rows": rows}

    @app.post("/orders/insert-cross")
    def insert_cross() -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        conn.execute(
            "INSERT INTO orders (id, tenant_id, total) VALUES (?, ?, ?)",
            (99, "tenant_b", 50),
        )
        return {"ok": True}

    @app.get("/orders/unparseable")
    def unparseable() -> dict[str, object]:
        zasp_firewall.set_tenant("tenant_a")
        try:
            conn.execute("SELECT * FROM orders VENDOR_EXT %%% INVALID(((")
        except sqlite3.OperationalError:
            return {"sqlite_error": True}
        return {"sqlite_error": False}

    return app


def test_tenant_idor_defaults_to_monitor_and_emits_metadata_only_event() -> None:
    zasp_firewall.protect()
    rt = get_runtime()
    rt.reload_env_config()
    rt.apply_policy_toml(
        """
[firewall]
mode = "block"

[tenant_idor]
protected_tables = [
  { table = "orders", tenant_column = "tenant_id" },
  { table = "items", tenant_column = "tenant_id" },
]
"""
    )
    rt.drain_event_batch(1000)

    try:
        client = TestClient(_build_app())
        resp = client.get("/orders/unsafe?order_id=2")
        assert resp.status_code == 200
        assert resp.json()["rows"] == [[2, 200]]

        events = rt.drain_event_batch(100)["events"]
        idor_events = [e for e in events if e["rule_id"] == "tenant_idor"]
        assert len(idor_events) == 1
        assert idor_events[0]["action"] == "monitor"
        assert "SELECT" not in str(idor_events[0])
    finally:
        rt.reload_env_config()


def test_tenant_idor_block_mode_enforces_joins_params_inserts_and_allows_unparseable() -> None:
    zasp_firewall.protect()
    rt = get_runtime()
    rt.reload_env_config()
    rt.apply_policy_toml(
        """
[tenant_idor]
mode = "block"
protected_tables = [
  { table = "orders", tenant_column = "tenant_id" },
  { table = "items", tenant_column = "tenant_id" },
]
"""
    )
    rt.drain_event_batch(1000)

    try:
        client = TestClient(_build_app())

        # Scoped query succeeds.
        ok = client.get("/orders/safe?order_id=1")
        assert ok.status_code == 200
        assert ok.json()["rows"] == [[1, 100]]

        # Unscoped SELECT, cross-tenant param, unscoped JOIN, and cross-tenant INSERT are blocked.
        for method, url in (
            ("GET", "/orders/unsafe?order_id=2"),
            ("GET", "/orders/cross-param?order_id=2"),
            ("GET", "/orders/join-unsafe"),
            ("POST", "/orders/insert-cross"),
        ):
            res = client.request(method, url)
            assert res.status_code == 403, f"expected 403 on {method} {url}, got {res.status_code}"
            assert "tenant_idor" not in res.text

        # Unparseable SQL fails open (not blocked by firewall) and increments counter.
        before = rt.engine.unparseable_sql_count()
        unp = client.get("/orders/unparseable")
        assert unp.status_code == 200
        assert unp.json() == {"sqlite_error": True}
        assert rt.engine.unparseable_sql_count() == before + 1

        # Fail-open under fault injection.
        def _boom() -> None:
            raise RuntimeError("injected tenant_idor fault")

        set_fault_injector(_boom)
        try:
            fo = client.get("/orders/unsafe?order_id=2")
            assert fo.status_code == 200
        finally:
            set_fault_injector(None)
            rt.reset_circuit_breaker()
    finally:
        rt.reload_env_config()
