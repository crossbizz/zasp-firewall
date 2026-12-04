"""End-to-end tests for the Python FastAPI/ASGI sample application."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from e2e.python_fastapi.app import create_app

from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime


def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Invoke any ASGI 3.0 application directly (works with FastAPI and minimal ASGI)."""
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "headers": headers or [],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }

    sent = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin1").lower()] = v.decode("latin1")
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    raw = b"".join(chunks).decode("utf-8")
    return status_code, resp_headers, json.loads(raw)


def test_fastapi_sample_app_blocks_attack_returns_403_without_rule_leak() -> None:
    app = create_app()
    runtime = get_runtime()
    runtime.drain_event_batch(100)

    status, _, data = _asgi_request(
        app,
        "GET",
        "/users/search",
        query="name=%27%20OR%20%271%27%3D%271",
    )
    assert status == 403
    assert data["error"] == "request_blocked"
    assert isinstance(data.get("request_id"), str) and len(data["request_id"]) > 0
    # Never reveal rule_id to the HTTP caller!
    assert "sql_injection" not in json.dumps(data)

    # Confirm detection event captured route, user (via set_user), and metadata-only digest.
    batch = runtime.drain_event_batch(10)
    assert len(batch["events"]) >= 1
    evt = batch["events"][-1]
    assert evt["rule_id"] == "sql_injection"
    assert evt["request"]["route"] == "/users/search"
    assert evt["actor"]["user_id"] == "usr_demo"
    assert "evidence" not in evt


def test_fastapi_sample_app_allows_benign_requests_including_apostrophe() -> None:
    app = create_app()
    status_ok, _, data_ok = _asgi_request(app, "GET", "/users/search", query="name=alice")
    assert status_ok == 200
    assert data_ok["users"] == [{"name": "alice", "role": "user"}]

    status_ap, _, data_ap = _asgi_request(app, "GET", "/users/safe", query="name=O%27Brien")
    assert status_ap == 200
    assert data_ap["users"] == [{"name": "O'Brien", "role": "admin"}]

    # JSON POST body attack is also blocked.
    post_body = json.dumps({"filters": {"name": "' OR '1'='1"}}).encode("utf-8")
    status_post, _, data_post = _asgi_request(
        app,
        "POST",
        "/orders/search",
        body=post_body,
        headers=[(b"content-type", b"application/json")],
    )
    assert status_post == 403
    assert data_post["error"] == "request_blocked"


def test_fastapi_sample_app_fails_open_on_injected_panic() -> None:
    app = create_app()

    def _boom() -> None:
        raise RuntimeError("injected panic in core check")

    set_fault_injector(_boom)
    try:
        status, _, data = _asgi_request(
            app,
            "GET",
            "/users/search",
            query="name=%27%20OR%20%271%27%3D%271",
        )
        assert status == 200
        assert len(data["users"]) >= 2
    finally:
        set_fault_injector(None)


def test_fastapi_custom_on_block_handler() -> None:
    import zasp_firewall

    app = create_app()
    zasp_firewall.on_block(lambda info: (403, {"custom_blocked": True, "rid": info["request_id"]}))
    try:
        status, _, data = _asgi_request(
            app,
            "GET",
            "/users/search",
            query="name=%27%20OR%20%271%27%3D%271",
        )
        assert status == 403
        assert data["custom_blocked"] is True
        assert isinstance(data["rid"], str)
    finally:
        zasp_firewall.on_block(None)
