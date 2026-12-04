"""Python false-positive suite: FastAPI, Flask, Django + Django ORM, and >=220 benign replays."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

import zasp_firewall
from fastapi import FastAPI, Request
from zasp_firewall.fail_open import check_sink
from zasp_firewall.runtime import get_runtime

from e2e.false_positives.benign_corpus import (
    BENIGN_ARGV_DATA_ARGS,
    BENIGN_NAMES,
    BENIGN_PUBLIC_URLS,
    BENIGN_RELATIVE_PATHS,
    BENIGN_RICH_TEXTS,
    build_benign_replay_requests,
)
from e2e.false_positives.framework_suites import run_django_orm_suite, run_flask_suite


def _seed_files(base_dir: Path) -> None:
    for rel in BENIGN_RELATIVE_PATHS:
        raw_parent = (base_dir / rel).parent
        if ".." in rel:
            # Ensure intermediate directories exist before `..` segments for POSIX open().
            cur = base_dir
            for part in Path(rel).parts[:-1]:
                if part == "..":
                    cur = cur.parent
                else:
                    cur = cur / part
                    cur.mkdir(parents=True, exist_ok=True)
        else:
            raw_parent.mkdir(parents=True, exist_ok=True)
        target = (base_dir / rel).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"benign content for {rel}", encoding="utf-8")


def _init_sqlite() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL, dept TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE articles ("
        "id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, "
        "title TEXT NOT NULL, body TEXT NOT NULL, category TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT, website TEXT)"
    )
    for idx, name in enumerate(BENIGN_NAMES, start=1):
        conn.execute(
            "INSERT INTO authors (id, name, dept) VALUES (?, ?, ?)",
            (idx, name, "engineering" if idx % 2 == 0 else "product"),
        )
        conn.execute(
            "INSERT INTO articles (author_id, title, body, category) VALUES (?, ?, ?, ?)",
            (
                idx,
                f"Guide by {name}",
                BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
                "engineering" if idx % 2 == 0 else "product",
            ),
        )
    conn.commit()
    return conn


def _sql_escape_literal(value: str) -> str:
    return value.replace("'", "''")


def _resolved_public_ip_for_url(url: str) -> list[str]:
    host = urllib.parse.urlsplit(url).hostname or ""
    if host.startswith("2606:") or host.startswith("2001:"):
        return [host]
    if all(ch.isdigit() or ch == "." for ch in host) and host:
        return [host]
    return ["93.184.216.34"]


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    form_body: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> tuple[int, str]:
    qs = urllib.parse.urlencode(query or {}).encode("utf-8")
    req_headers: list[tuple[bytes, bytes]] = [(b"host", b"testserver")]
    raw_body = b""
    if json_body is not None:
        raw_body = json.dumps(json_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/json"))
    elif form_body is not None:
        raw_body = urllib.parse.urlencode(form_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/x-www-form-urlencoded"))
    if headers:
        for k, v in headers.items():
            req_headers.append((k.lower().encode("ascii"), v.encode("utf-8")))
    if cookies:
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
        req_headers.append((b"cookie", cookie_hdr.encode("utf-8")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": qs,
        "headers": req_headers,
        "client": ("127.0.0.1", 52000),
    }
    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 500
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body", b"")))

    await app(scope, receive, send)
    return status, b"".join(chunks).decode("utf-8", errors="replace")


def _build_fastapi_fp_app(conn: sqlite3.Connection, base_dir: Path) -> Any:
    app = FastAPI(title="zasp-fp-fastapi")

    @app.get("/fp/sql/search")
    def sql_search(q: str = "", sort: str = "name", page: int = 1) -> dict[str, Any]:
        _ = (sort, page)
        rows = conn.execute(
            "SELECT a.id, a.name, ar.title FROM authors a "
            "INNER JOIN articles ar ON ar.author_id = a.id "
            "WHERE a.name LIKE ? OR ar.body LIKE ? ORDER BY a.id ASC LIMIT 10",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
        return {"count": len(rows)}

    @app.get("/fp/sql/escaped")
    def sql_escaped(name: str = "") -> dict[str, Any]:
        safe = _sql_escape_literal(name)
        rows = conn.execute(f"SELECT id, name FROM authors WHERE name = '{safe}'").fetchall()
        return {"count": len(rows)}

    @app.post("/fp/sql/articles")
    def sql_articles(body: dict[str, Any]) -> dict[str, Any]:
        title = str(body.get("title", ""))
        content = str(body.get("body", ""))
        conn.execute(
            "INSERT INTO articles (author_id, title, body, category) VALUES (?, ?, ?, ?)",
            (1, title, content, "engineering"),
        )
        return {"ok": True}

    @app.get("/fp/sql/analytics")
    def sql_analytics(filter: str = "", category: str = "engineering") -> dict[str, Any]:  # noqa: A002
        rows = conn.execute(
            "SELECT a.dept, COUNT(ar.id) AS total FROM authors a "
            "LEFT JOIN articles ar ON ar.author_id = a.id "
            "WHERE ar.body IS NOT NULL AND (ar.category = ? OR ar.title LIKE ?) "
            "GROUP BY a.dept ORDER BY total DESC LIMIT 10",
            (category, f"%{filter}%"),
        ).fetchall()
        return {"groups": len(rows)}

    @app.post("/fp/sql/comment")
    async def sql_comment(request: Request) -> dict[str, Any]:
        raw = (await request.body()).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw)
        author = (form.get("author") or [""])[0]
        comment = (form.get("comment") or [""])[0]
        website = (form.get("website") or [""])[0]
        conn.execute(
            "INSERT INTO comments (author, body, website) VALUES (?, ?, ?)",
            (author, comment, website),
        )
        return {"ok": True}

    @app.get("/fp/files/read")
    def file_read_get(file: str = "readme.txt") -> dict[str, Any]:
        target = base_dir / file
        with open(target, encoding="utf-8") as fh:
            return {"len": len(fh.read())}

    @app.post("/fp/files/read")
    def file_read_post(body: dict[str, Any]) -> dict[str, Any]:
        rel = str(body.get("file", "readme.txt"))
        text = (base_dir / rel).read_text(encoding="utf-8")
        return {"len": len(text)}

    @app.get("/fp/shell/echo")
    def shell_echo_get(msg: str = "") -> dict[str, Any]:
        proc = subprocess.run(
            [sys.executable, "-c", "import sys; print(len(sys.argv[1]))", "--", msg],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        return {"rc": proc.returncode}

    @app.post("/fp/shell/echo")
    def shell_echo_post(body: dict[str, Any]) -> dict[str, Any]:
        msg = str(body.get("msg", ""))
        proc = subprocess.run(
            [sys.executable, "-c", "import sys; print(len(sys.argv[1]))", "--", msg],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        return {"rc": proc.returncode}

    @app.get("/fp/net/check")
    def net_check_get(url: str = "") -> dict[str, Any]:
        check_sink(
            sink_kind="ssrf",
            sink_package="urllib",
            sink_operation="http.request",
            payload=url,
            dialect="http",
            resolved_ips=_resolved_public_ip_for_url(url),
        )
        return {"ok": True}

    @app.post("/fp/net/check")
    def net_check_post(body: dict[str, Any]) -> dict[str, Any]:
        url = str(body.get("url", ""))
        check_sink(
            sink_kind="ssrf",
            sink_package="urllib",
            sink_operation="http.request",
            payload=url,
            dialect="http",
            resolved_ips=_resolved_public_ip_for_url(url),
        )
        return {"ok": True}

    @app.post("/fp/workflow")
    def workflow(body: dict[str, Any]) -> dict[str, Any]:
        user = str(body.get("user", ""))
        note = str(body.get("note", ""))
        rel = str(body.get("file", "readme.txt"))
        echo_arg = str(body.get("echo_arg", ""))
        webhook = str(body.get("webhook", ""))

        conn.execute(
            "INSERT INTO comments (author, body, website) VALUES (?, ?, ?)",
            (user, note, webhook),
        )
        _ = (base_dir / rel).read_text(encoding="utf-8")
        subprocess.run(
            [sys.executable, "-c", "pass", "--", echo_arg],
            shell=False,
            capture_output=True,
            check=False,
        )
        check_sink(
            sink_kind="ssrf",
            sink_package="urllib",
            sink_operation="http.request",
            payload=webhook,
            dialect="http",
            resolved_ips=_resolved_public_ip_for_url(webhook),
        )
        return {"ok": True}

    return app


def run_python_false_positive_suite() -> dict[str, Any]:
    """Run FastAPI replay, Flask, and Django ORM suites under block mode; expect 0 blocks."""
    os.environ["ZASP_FIREWALL_MODE"] = "block"
    zasp_firewall.protect()
    rt = get_runtime()
    rt.set_kill_switch(False)
    rt.reset_circuit_breaker()
    rt.reload_env_config()

    total_requests = 0
    blocked_cases: list[str] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        base_dir = Path(tmpdir)
        _seed_files(base_dir)
        conn = _init_sqlite()
        try:
            # 1. FastAPI benign traffic replay (>=220 requests across SQL, shell, path, SSRF)
            fastapi_app = _build_fastapi_fp_app(conn, base_dir)
            replay_reqs = build_benign_replay_requests()

            async def _replay_all() -> None:
                nonlocal total_requests
                for item in replay_reqs:
                    status, body = await _asgi_request(
                        fastapi_app,
                        item["method"],
                        item["path"],
                        query=item.get("query"),
                        json_body=item.get("json_body"),
                        form_body=item.get("form_body"),
                        headers=item.get("headers"),
                        cookies=item.get("cookies"),
                    )
                    total_requests += 1
                    if status != 200:
                        blocked_cases.append(f"fastapi:{item['id']}:status_{status}:{body[:80]}")

            asyncio.run(_replay_all())

            # 2. Flask framework suite
            flask_total, flask_blocks = run_flask_suite(conn, base_dir)
            total_requests += flask_total
            blocked_cases.extend(flask_blocks)
        finally:
            conn.close()

    # 3. Real Django ORM suite
    django_total, django_blocks = run_django_orm_suite()
    total_requests += django_total
    blocked_cases.extend(django_blocks)

    return {
        "language": "python",
        "requests_total": total_requests,
        "blocks": len(blocked_cases),
        "blocked_cases": blocked_cases[:25],
        "benign_argv_checked": len(BENIGN_ARGV_DATA_ARGS),
        "benign_urls_checked": len(BENIGN_PUBLIC_URLS),
    }


if __name__ == "__main__":
    print(json.dumps(run_python_false_positive_suite()))
