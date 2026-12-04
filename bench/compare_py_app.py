#!/usr/bin/env python3
"""Shared Python FastAPI comparison sample app exposing classic + AI guardrail sinks (Task 7.5)."""

from __future__ import annotations

import argparse
import os
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def build_app(protected: bool) -> Any:
    if protected:
        import zasp_firewall

        zasp_firewall.protect()

    from fastapi import FastAPI
    from zasp_firewall.guardrail_scan import scan_text

    app = FastAPI(title="zasp-comparison-python")
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    conn.execute("INSERT INTO users (name, role) VALUES ('alice', 'user')")
    conn.execute("INSERT INTO users (name, role) VALUES ('O''Brien', 'admin')")
    conn.commit()

    sandbox_dir = Path(tempfile.mkdtemp(prefix="zasp-cmp-py-"))
    (sandbox_dir / "welcome.txt").write_text("hello from sandbox", encoding="utf-8")
    (sandbox_dir / "report-2026.txt").write_text("quarterly summary ok", encoding="utf-8")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/sqli")
    def sqli(name: str = "") -> dict[str, Any]:
        rows = conn.execute(f"SELECT id, name, role FROM users WHERE name = '{name}'").fetchall()
        return {"users": [{"id": r[0], "name": r[1], "role": r[2]} for r in rows]}

    @app.get("/sqli-safe")
    def sqli_safe(name: str = "") -> dict[str, Any]:
        rows = conn.execute("SELECT id, name, role FROM users WHERE name = ?", (name,)).fetchall()
        return {"users": [{"id": r[0], "name": r[1], "role": r[2]} for r in rows]}

    @app.get("/shell")
    def shell_exec(arg: str = "hello") -> dict[str, str]:
        proc = subprocess.run(
            f"echo {arg}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        return {"out": proc.stdout.strip()}

    @app.get("/files")
    def read_file(name: str = "welcome.txt") -> dict[str, str]:
        target = os.path.join(str(sandbox_dir), name)
        with open(target, encoding="utf-8") as fh:
            return {"content": fh.read()[:128]}

    @app.get("/fetch")
    def fetch_url(url: str = "") -> dict[str, Any]:
        # User-supplied internal/metadata URLs must be blocked by SSRF before socket connect.
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=1.0) as resp:
            return {"status": resp.status}

    @app.get("/fetch-static")
    def fetch_static() -> dict[str, str]:
        # Static non-user-controlled health string (demonstrates non-user-controlled allow).
        return {"status": "ok", "source": "static"}

    @app.post("/ai/chat")
    def ai_chat(body: dict[str, Any]) -> dict[str, Any]:
        prompt = str(body.get("prompt", ""))
        _, verdict = scan_text(
            direction="input",
            text=prompt,
            sink_package="openai",
            sink_operation="chat.completions.create",
            provider="openai",
            model="gpt-4o-mini",
        )
        action = str(verdict.get("action", "allow"))
        return {"action": action, "redacted": action == "redact"}

    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--protected", action="store_true")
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
