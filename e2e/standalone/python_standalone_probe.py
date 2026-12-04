"""Standalone Python ASGI probe: outbound network disabled + live policy reload."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

from zasp_firewall.runtime import get_runtime

from e2e.python_fastapi.app import create_app


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, str]:
    qs = urllib.parse.urlencode(query or {}).encode("utf-8")
    body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"standalone.local")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": qs,
        "headers": headers,
        "client": ("127.0.0.1", 55000),
        "server": ("127.0.0.1", 8000),
    }
    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))

    await app(scope, receive, send)
    return status_code, b"".join(chunks).decode("utf-8", errors="replace")


def _wait_for_mode(expected_mode: str, timeout_s: float = 2.0) -> bool:
    rt = get_runtime()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if rt.effective_mode == expected_mode:
            return True
        time.sleep(0.02)
    return rt.effective_mode == expected_mode


def _wait_for_error_increase(prev_count: int, timeout_s: float = 2.0) -> bool:
    rt = get_runtime()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if rt.policy_error_count > prev_count:
            return True
        time.sleep(0.02)
    return rt.policy_error_count > prev_count


async def _run_probe(policy_path: Path) -> dict[str, Any]:
    outbound_attempts: list[str] = []
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex

    def _blocked_connect(self: socket.socket, address: Any) -> Any:
        outbound_attempts.append(f"connect:{address}")
        raise OSError("outbound network disabled in standalone test")

    def _blocked_connect_ex(self: socket.socket, address: Any) -> Any:
        outbound_attempts.append(f"connect_ex:{address}")
        return 101  # ENETUNREACH

    socket.socket.connect = _blocked_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _blocked_connect_ex  # type: ignore[method-assign]

    failures: list[str] = []
    try:
        logging.basicConfig(level=logging.INFO, stream=sys.stderr, force=True)
        app = create_app()
        rt = get_runtime()
        attack = "' OR '1'='1"

        # 1. Standalone block mode: attack -> 403, benign -> 200.
        st_atk, body_atk = await _asgi_request(app, "GET", "/users/search", query={"name": attack})
        if st_atk != 403:
            failures.append(f"py_standalone:initial_attack_status_{st_atk}")
        if "sql_injection" in body_atk:
            failures.append("py_standalone:rule_leaked_in_403")

        st_ok, _ = await _asgi_request(app, "GET", "/users/search", query={"name": "alice"})
        if st_ok != 200:
            failures.append(f"py_standalone:benign_status_{st_ok}")

        # 2. Live reload -> monitor mode (without restart).
        policy_path.write_text('[firewall]\nmode = "monitor"\n', encoding="utf-8")
        if not _wait_for_mode("monitor"):
            failures.append("py_reload:monitor_mode_not_applied")
        st_mon, _ = await _asgi_request(app, "GET", "/users/search", query={"name": attack})
        if st_mon != 200:
            failures.append(f"py_reload:monitor_attack_status_{st_mon}")

        # 3. Write invalid TOML -> rejected, previous `monitor` mode preserved!
        prev_errs = rt.policy_error_count
        policy_path.write_text('[firewall]\nmode = "invalid_garbage"\n', encoding="utf-8")
        if not _wait_for_error_increase(prev_errs):
            failures.append("py_reload:invalid_policy_error_not_recorded")
        if rt.effective_mode != "monitor":
            failures.append(f"py_reload:invalid_overwrote_mode_{rt.effective_mode}")
        st_kept, _ = await _asgi_request(app, "GET", "/users/search", query={"name": attack})
        if st_kept != 200:
            failures.append(f"py_reload:invalid_attack_status_{st_kept}")

        # 4. Restore valid block mode -> attack blocked again (403).
        policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")
        if not _wait_for_mode("block"):
            failures.append("py_reload:block_mode_not_restored")
        st_blk, _ = await _asgi_request(
            app,
            "POST",
            "/orders/search",
            json_body={"filters": {"name": attack}},
        )
        if st_blk != 403:
            failures.append(f"py_reload:restored_block_status_{st_blk}")

        rt.stop_policy_watcher()
    finally:
        socket.socket.connect = orig_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = orig_connect_ex  # type: ignore[method-assign]

    return {
        "outbound_connections": len(outbound_attempts),
        "outbound_attempts": outbound_attempts,
        "failed_cases": failures,
    }


def main() -> int:
    policy_path = Path(os.environ["ZASP_FIREWALL_POLICY_FILE"])
    result = asyncio.run(_run_probe(policy_path))
    print(json.dumps(result))
    return 0 if (result["outbound_connections"] == 0 and not result["failed_cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
