"""Minimal FastAPI + SQLite app protected by zasp-firewall."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path

import zasp_firewall

# Resolve the local zasp-firewall.toml next to this file before calling protect().
_DEFAULT_POLICY = Path(__file__).resolve().parent / "zasp-firewall.toml"
os.environ.setdefault("ZASP_FIREWALL_POLICY_FILE", str(_DEFAULT_POLICY))

zasp_firewall.protect()

# Optional: customize blocked HTTP responses by setting CUSTOM_BLOCK_RESPONSE=1.
if os.environ.get("CUSTOM_BLOCK_RESPONSE") == "1":
    zasp_firewall.on_block(
        lambda info: {
            "status": 403,
            "body": {
                "error": "access_denied",
                "reference": info["request_id"],
            },
            "headers": {"X-Request-Id": info["request_id"]},
        }
    )

from fastapi import FastAPI  # noqa: E402

app = FastAPI(title="zasp-firewall FastAPI example")

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
db.execute("INSERT INTO users (name) VALUES ('alice')")
db.execute("INSERT INTO users (name) VALUES ('O''Reilly')")
db.commit()

FILES_DIR = Path(tempfile.mkdtemp(prefix="zasp-fastapi-example-"))
(FILES_DIR / "welcome.txt").write_text("Hello from zasp-firewall.\n", encoding="utf-8")


@app.get("/users/safe")
def get_user_safe(name: str):
    """Parameterized query: names with apostrophes like O'Reilly return 200."""
    zasp_firewall.set_user("demo_user", role="viewer")
    rows = db.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()
    return {"rows": [{"id": r[0], "name": r[1]} for r in rows]}


@app.get("/users")
def get_user(name: str):
    """Intentionally string-formatted query to demonstrate SQLi blocking."""
    zasp_firewall.set_user("demo_user", role="viewer")
    sql = f"SELECT id, name FROM users WHERE name = '{name}'"
    rows = db.execute(sql).fetchall()
    return {"rows": [{"id": r[0], "name": r[1]} for r in rows]}


@app.get("/files")
def read_file(name: str):
    """Intentionally joins user input onto FILES_DIR to demonstrate path traversal blocking."""
    zasp_firewall.set_user("demo_user", role="viewer")
    target = os.path.join(str(FILES_DIR), name)
    with open(target, encoding="utf-8") as fh:
        return {"file": name, "content": fh.read()}


@app.post("/login")
def login():
    """Protected by [[rate_limits]] in zasp-firewall.toml (3 requests / 60s per IP)."""
    return {"status": "ok"}
