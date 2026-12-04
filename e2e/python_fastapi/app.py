"""Sample FastAPI (with ASGI fallback) app demonstrating SQL injection protection."""

from __future__ import annotations

import json
import sqlite3
import urllib.parse
from typing import Any

import zasp_firewall
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware


def _init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    conn.execute("INSERT INTO users (name, role) VALUES ('alice', 'user')")
    conn.execute("INSERT INTO users (name, role) VALUES ('O''Brien', 'admin')")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total INTEGER)")
    conn.execute("INSERT INTO orders (customer, total) VALUES ('alice', 120)")
    conn.execute("INSERT INTO orders (customer, total) VALUES ('bob', 250)")
    conn.commit()
    return conn


def _create_fallback_asgi_app(conn: sqlite3.Connection) -> Any:
    """Minimal ASGI 3.0 implementation used when FastAPI is not installed."""

    async def _raw_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        path = str(scope.get("path", "/"))
        method = str(scope.get("method", "GET")).upper()
        qs = urllib.parse.parse_qs(bytes(scope.get("query_string", b"")).decode("utf-8"))

        status = 200
        payload: dict[str, Any] = {}

        if method == "GET" and path == "/users/search":
            zasp_firewall.set_user("usr_demo", role="guest")
            name = (qs.get("name") or [""])[0]
            rows = conn.execute(f"SELECT name, role FROM users WHERE name = '{name}'").fetchall()
            payload = {"users": [{"name": r[0], "role": r[1]} for r in rows]}
        elif method == "GET" and path == "/users/safe":
            zasp_firewall.set_user("usr_demo", role="guest")
            name = (qs.get("name") or [""])[0]
            rows = conn.execute("SELECT name, role FROM users WHERE name = ?", (name,)).fetchall()
            payload = {"users": [{"name": r[0], "role": r[1]} for r in rows]}
        elif method == "POST" and path == "/orders/search":
            zasp_firewall.set_user("usr_demo", role="guest")
            msg = await receive()
            body = json.loads(bytes(msg.get("body", b"{}")).decode("utf-8") or "{}")
            name = str(body.get("filters", {}).get("name", ""))
            rows = conn.execute(
                f"SELECT customer, total FROM orders WHERE customer = '{name}'"
            ).fetchall()
            payload = {"orders": [{"customer": r[0], "total": r[1]} for r in rows]}
        else:
            status = 404
            payload = {"error": "not_found"}

        encoded = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(encoded)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": encoded, "more_body": False})

    return ZaspASGIFirewallMiddleware(_raw_app)


def create_app() -> Any:
    """Create the sample FastAPI application with zasp-firewall protection active."""
    zasp_firewall.protect()
    conn = _init_db()

    try:
        from fastapi import FastAPI
    except ModuleNotFoundError:
        return _create_fallback_asgi_app(conn)

    app = FastAPI(title="zasp-firewall sample app")

    @app.get("/users/search")
    def search_users(name: str = "") -> dict[str, Any]:
        zasp_firewall.set_user("usr_demo", role="guest")
        rows = conn.execute(f"SELECT name, role FROM users WHERE name = '{name}'").fetchall()
        return {"users": [{"name": r[0], "role": r[1]} for r in rows]}

    @app.get("/users/safe")
    def search_users_safe(name: str = "") -> dict[str, Any]:
        zasp_firewall.set_user("usr_demo", role="guest")
        rows = conn.execute("SELECT name, role FROM users WHERE name = ?", (name,)).fetchall()
        return {"users": [{"name": r[0], "role": r[1]} for r in rows]}

    @app.post("/orders/search")
    def search_orders(body: dict[str, Any]) -> dict[str, Any]:
        zasp_firewall.set_user("usr_demo", role="guest")
        filters = body.get("filters") if isinstance(body.get("filters"), dict) else {}
        name = str(filters.get("name", ""))
        rows = conn.execute(
            f"SELECT customer, total FROM orders WHERE customer = '{name}'"
        ).fetchall()
        return {"orders": [{"customer": r[0], "total": r[1]} for r in rows]}

    return app
