"""Realistic FastAPI + SQLite sample server for apples-to-apples Gate 2 benchmarking."""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from typing import Any


def _init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT, region TEXT, email TEXT)"
    )
    conn.execute(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, customer TEXT, "
        "sku TEXT, total_cents INTEGER, status TEXT, notes TEXT)"
    )
    users = [
        ("alice", "user", "us-west-2", "alice@example.org"),
        ("O'Brien", "admin", "us-east-1", "obrien@example.org"),
        ("bob", "user", "eu-west-1", "bob@example.org"),
    ]
    for i in range(4, 121):
        users.append((f"customer_{i:03d}", "user", f"region-{i % 5}", f"c{i}@example.org"))
    conn.executemany("INSERT INTO users (name, role, region, email) VALUES (?, ?, ?, ?)", users)

    orders = []
    for i in range(1, 10001):
        uid = (i % 120) + 1
        cust = users[uid - 1][0]
        orders.append(
            (
                uid,
                cust,
                f"SKU-{(i % 40) + 100}",
                1000 + (i * 37) % 9000,
                "paid" if i % 3 != 0 else "shipped",
                f"Quarterly order batch #{i} processed via standard fulfillment pipeline",
            )
        )
    conn.executemany(
        "INSERT INTO orders (user_id, customer, sku, total_cents, status, notes) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        orders,
    )
    conn.commit()
    return conn


def build_app(protected: bool) -> Any:
    if protected:
        os.environ.setdefault("ZASP_FIREWALL_MODE", "block")
        import zasp_firewall

        zasp_firewall.protect()

    from fastapi import FastAPI

    conn = _init_db()
    app = FastAPI(title="zasp-bench-app")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/users/search")
    async def search_users(name: str = "") -> dict[str, Any]:
        rows = conn.execute(
            "SELECT u.id, u.name, u.role, u.region, o.id, o.sku, o.total_cents, o.status, o.notes "
            f"FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE u.name = '{name}' "
            "ORDER BY o.id DESC LIMIT 25"
        ).fetchall()
        return {
            "results": [
                {
                    "user_id": r[0],
                    "name": r[1],
                    "role": r[2],
                    "region": r[3],
                    "order_id": r[4],
                    "sku": r[5],
                    "total_cents": r[6],
                    "status": r[7],
                    "notes": r[8],
                }
                for r in rows
            ]
        }

    @app.get("/users/safe")
    async def search_users_safe(name: str = "") -> dict[str, Any]:
        rows = conn.execute(
            "SELECT u.id, u.name, u.role, u.region, o.id, o.sku, o.total_cents, o.status, o.notes "
            "FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE u.name = ? "
            "ORDER BY o.id DESC LIMIT 25",
            (name,),
        ).fetchall()
        return {
            "results": [
                {
                    "user_id": r[0],
                    "name": r[1],
                    "role": r[2],
                    "region": r[3],
                    "order_id": r[4],
                    "sku": r[5],
                    "total_cents": r[6],
                    "status": r[7],
                    "notes": r[8],
                }
                for r in rows
            ]
        }

    @app.post("/orders/search")
    async def search_orders(body: dict[str, Any]) -> dict[str, Any]:
        filters = body.get("filters") if isinstance(body.get("filters"), dict) else {}
        name = str(filters.get("name", ""))
        rows = conn.execute(
            "SELECT o.id, o.customer, o.sku, o.total_cents, o.status, o.notes, u.region "
            "FROM orders o JOIN users u ON u.id = o.user_id WHERE o.customer = ? "
            "ORDER BY o.total_cents DESC LIMIT 25",
            (name,),
        ).fetchall()
        return {
            "orders": [
                {
                    "id": r[0],
                    "customer": r[1],
                    "sku": r[2],
                    "total_cents": r[3],
                    "status": r[4],
                    "notes": r[5],
                    "region": r[6],
                }
                for r in rows
            ]
        }

    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--protected", action="store_true")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    import uvicorn

    app = build_app(args.protected)
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=args.port,
        log_level="critical",
        access_log=False,
    )
    server = uvicorn.Server(config)
    sys.stdout.write(f"READY:{args.port}\n")
    sys.stdout.flush()
    server.run()


if __name__ == "__main__":
    main()
