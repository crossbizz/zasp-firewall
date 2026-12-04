"""Subprocess probe exercising the Python sample app with planted privacy canaries."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import urllib.parse
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import scan_text
from zasp_firewall.runtime import get_runtime

from e2e.python_fastapi.app import create_app
from tools.mock_zasp.canary import DEFAULT_CANARIES


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, str]:
    qs = urllib.parse.urlencode(query or {}).encode("ascii")
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": qs,
        "headers": headers,
        "client": ("127.0.0.1", 50001),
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

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))

    await app(scope, receive, send)
    return status, b"".join(chunks).decode("utf-8", errors="replace")


def main() -> int:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(message)s")
    app = create_app()
    runtime = get_runtime()
    runtime.stop_reporter()

    results: list[dict[str, Any]] = []
    for idx, (name, canary) in enumerate(DEFAULT_CANARIES.items()):
        attack = f"' OR '{canary}'='{canary}"
        if idx % 2 == 0:
            status, body = asyncio.run(
                _asgi_request(app, "GET", "/users/search", query={"name": attack})
            )
        else:
            status, body = asyncio.run(
                _asgi_request(
                    app, "POST", "/orders/search", json_body={"filters": {"name": attack}}
                )
            )
        results.append({"canary": name, "status": status, "body": body})

    # Exercise LLM guardrail data paths (redact + block) with planted prompt & API key canaries.
    prompt_canary = DEFAULT_CANARIES["prompt"]
    api_key_canary = DEFAULT_CANARIES["api_key"]
    redacted_out, _ = scan_text(
        direction="input",
        text=f"Customer prompt {prompt_canary} with key {api_key_canary}",
        sink_package="openai",
        sink_operation="chat.completions.create",
        provider="openai",
        model="gpt-4o-mini",
    )
    if api_key_canary in redacted_out:
        raise RuntimeError("LLM privacy probe failed to redact api_key canary")

    try:
        scan_text(
            direction="input",
            text=f"Prompt {prompt_canary} using AKIAIOSFODNN7EXAMPLE",
            sink_package="anthropic",
            sink_operation="messages.create",
            provider="anthropic",
            model="claude-3-5-sonnet-20241022",
        )
        results.append({"canary": "llm_block", "status": 200, "body": "unexpected_allow"})
    except FirewallBlockedError:
        results.append({"canary": "llm_block", "status": 403, "body": '{"error":"blocked"}'})

    # First flush exercises the injected 503 error log path; subsequent flushes deliver all batches.
    for _ in range(5):
        sent = runtime.flush_reporter()
        if sent and runtime.buffered_events() == 0:
            break
    runtime.stop_reporter()

    print(json.dumps({"results": results}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
