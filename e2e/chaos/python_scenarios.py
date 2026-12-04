"""Python Gate 3 chaos scenarios executed in an isolated process (fork-safe)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
import types
import urllib.parse
from pathlib import Path
from typing import Any

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.hooks.psycopg2_hook import hook_psycopg2_module
from zasp_firewall.runtime import get_runtime

from e2e.python_fastapi.app import create_app


async def _asgi_get(app: Any, path: str, query: dict[str, str]) -> tuple[int, str]:
    qs = urllib.parse.urlencode(query).encode("ascii")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": qs,
        "headers": [(b"host", b"testserver")],
        "client": ("127.0.0.1", 50002),
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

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


def _post_mock(url: str, payload: dict[str, Any]) -> None:
    import urllib.request

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=3.0):
        return


def _get_mock_events_count(mock_url: str) -> int:
    import urllib.request

    with urllib.request.urlopen(f"{mock_url}/_mock/state", timeout=3.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return int(data.get("events_count", 0))


def _reset_runtime(mock_url: str | None = None, token: str | None = None) -> None:
    rt = get_runtime()
    set_fault_injector(None)
    rt.set_kill_switch(False)
    rt.reset_circuit_breaker()
    rt.set_check_deadline_ms(5.0)
    if mock_url is not None:
        os.environ["ZASP_URL"] = mock_url
    else:
        os.environ.pop("ZASP_URL", None)
    if token is not None:
        os.environ["ZASP_TOKEN"] = token
    else:
        os.environ.pop("ZASP_TOKEN", None)
    os.environ["ZASP_FIREWALL_MODE"] = "block"
    rt.reload_env_config()


def _scenario(sid: str, fn: Any) -> dict[str, Any]:
    try:
        details = fn()
        return {
            "id": sid,
            "language": "python",
            "passed": True,
            "app_visible_errors": 0,
            "details": str(details or "ok"),
        }
    except Exception as exc:
        return {
            "id": sid,
            "language": "python",
            "passed": False,
            "app_visible_errors": 1,
            "details": f"{type(exc).__name__}: {exc}",
        }


def run_python_chaos(mock_url: str, closed_url: str, token: str) -> list[dict[str, Any]]:
    app = create_app()
    rt = get_runtime()
    rt.stop_reporter()
    results: list[dict[str, Any]] = []

    def s_detector_panics() -> str:
        _reset_runtime()
        set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("injected detector panic")))
        try:
            # 1. SQLi via live FastAPI/ASGI app returns 200 (zero app error).
            status, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
            if status != 200:
                raise AssertionError(f"sql panic produced HTTP {status}")

            # 2. Shell, path, and SSRF sinks all fail open without raising.
            with tempfile.TemporaryDirectory() as td:
                safe_file = Path(td) / "ok.txt"
                safe_file.write_text("hello", encoding="utf-8")
                ctx = RequestContext(
                    request_id="req_chaos_py_all",
                    method="GET",
                    route="/chaos",
                    inputs=[
                        ("query", "cmd", "; true"),
                        ("query", "file", "../ok.txt"),
                        ("query", "host", "127.0.0.1"),
                    ],
                )
                tok = set_request_context(ctx)
                try:
                    proc = subprocess.run(
                        "echo ok; true",
                        shell=True,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if proc.returncode != 0:
                        raise AssertionError("shell fail-open failed")
                    # Open valid file while traversal input is present -> must not raise.
                    with open(safe_file, encoding="utf-8") as fh:
                        if fh.read() != "hello":
                            raise AssertionError("file fail-open failed")
                    # DNS lookup with loopback input -> must fail open and resolve.
                    addrs = socket.getaddrinfo("127.0.0.1", 80)
                    if not addrs:
                        raise AssertionError("dns fail-open failed")
                finally:
                    reset_request_context(tok)
        finally:
            _reset_runtime()
        return "all 4 detectors failed open with 0 app errors"

    def s_deadline() -> str:
        _reset_runtime()
        rt.set_check_deadline_ms(2.0)
        before = rt.checks_timed_out
        set_fault_injector(lambda: time.sleep(0.012))
        try:
            status, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
            if status != 200:
                raise AssertionError(f"deadline overrun returned HTTP {status}")
            if rt.checks_timed_out <= before:
                raise AssertionError("checks_timed_out did not increment")
        finally:
            _reset_runtime()
        return "deadline overrun allowed and counted"

    def s_circuit_breaker() -> str:
        _reset_runtime()
        set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("cb boom")))
        try:
            for _ in range(5):
                status, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
                if status != 200:
                    raise AssertionError(f"breaker fault returned HTTP {status}")
        finally:
            set_fault_injector(None)
        try:
            if not rt.is_hook_disabled("sqlite3"):
                raise AssertionError("sqlite3 breaker did not open")
            # sqlite3 bypassed while subprocess still blocks!
            status, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
            if status != 200:
                raise AssertionError(f"open breaker returned HTTP {status}")
            ctx = RequestContext(
                request_id="req_cb_shell",
                method="POST",
                route="/run",
                inputs=[("body", "cmd", "&& id")],
            )
            tok = set_request_context(ctx)
            try:
                blocked = False
                try:
                    subprocess.run("echo x && id", shell=True, check=False)
                except zasp_firewall.FirewallBlockedError:
                    blocked = True
                if not blocked:
                    raise AssertionError("other hook subprocess failed to remain active")
            finally:
                reset_request_context(tok)
        finally:
            _reset_runtime()
        return "per-hook breaker isolated sqlite3 while subprocess stayed active"

    def s_kill_switch() -> str:
        _reset_runtime()
        kill_cfg = json.dumps(
            {
                "schema": "zasp.firewall.config/v1",
                "version": 90,
                "enabled": True,
                "kill_switch": True,
                "default_mode": "block",
                "rules": {"sql_injection": {"mode": "block"}},
            }
        )
        rt.swap_config_json(kill_cfg)
        status, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        if status != 200:
            raise AssertionError(f"kill switch returned HTTP {status}")
        _reset_runtime()
        status2, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        if status2 != 403:
            raise AssertionError(f"post kill-switch restore returned HTTP {status2}")
        return "kill switch bypassed and restored cleanly"

    def s_unsupported_version() -> str:
        _reset_runtime()
        fake = types.ModuleType("psycopg2_chaos_future")
        fake.__version__ = "9.9.9"  # type: ignore[attr-defined]
        orig = lambda *a, **kw: "raw"  # noqa: E731
        fake.connect = orig  # type: ignore[attr-defined]
        hook_psycopg2_module(fake)
        if fake.connect is not orig:
            raise AssertionError("unsupported driver was monkey-patched")
        statuses = {h["package"]: h for h in rt.get_hook_statuses()}
        if statuses.get("psycopg2", {}).get("state") != "unsupported_version":
            raise AssertionError("unsupported version not reported in hook statuses")
        return "unsupported driver left unhooked and reported"

    def s_zasp_down() -> str:
        _reset_runtime(closed_url, token)
        status, _ = asyncio.run(_asgi_get(app, "/users/safe", {"name": "alice"}))
        if status != 200:
            raise AssertionError(f"benign req with Zasp down returned HTTP {status}")
        status_atk, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        if status_atk != 403:
            raise AssertionError(f"attack req with Zasp down returned HTTP {status_atk}")
        rt.start_reporter()
        rt.flush_reporter()
        rt.stop_reporter()
        _reset_runtime()
        return "connection refused handled with 0 app errors"

    def s_zasp_slow() -> str:
        _post_mock(
            f"{mock_url}/_mock/faults",
            {"path": "/api/v1/firewall/events", "delay_ms": 1500, "remaining": 2},
        )
        _reset_runtime(mock_url, token)
        os.environ["ZASP_FLUSH_INTERVAL_MS"] = "50"
        rt.start_reporter()
        try:
            t0 = time.perf_counter()
            s1, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
            s2, _ = asyncio.run(_asgi_get(app, "/users/safe", {"name": "alice"}))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if s1 != 403 or s2 != 200:
                raise AssertionError(f"unexpected statuses under slow Zasp: {s1}, {s2}")
            if elapsed_ms > 500.0:
                raise AssertionError(f"request latency degraded ({elapsed_ms:.1f}ms)")
        finally:
            rt.stop_reporter()
            _post_mock(f"{mock_url}/_mock/reset", {})
            _reset_runtime()
        return f"slow Zasp did not stall requests ({elapsed_ms:.1f}ms)"

    def s_zasp_faults() -> str:
        _post_mock(f"{mock_url}/_mock/reset", {})
        _reset_runtime(mock_url, token)
        rt.stop_reporter()
        # Generate one event and flush against 503, 429, garbage, then healthy 202.
        status_atk, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        if status_atk != 403:
            raise AssertionError(f"expected 403 got {status_atk}")
        for fault in (
            {"path": "/api/v1/firewall/events", "status": 503, "remaining": 1},
            {"path": "/api/v1/firewall/events", "status": 429, "retry_after": 0, "remaining": 1},
            {
                "path": "/api/v1/firewall/events",
                "status": 502,
                "malformed_body": True,
                "remaining": 1,
            },
        ):
            _post_mock(f"{mock_url}/_mock/faults", fault)
            rt.flush_reporter()
            s_ok, _ = asyncio.run(_asgi_get(app, "/users/safe", {"name": "alice"}))
            if s_ok != 200:
                raise AssertionError(f"fault {fault} caused app status {s_ok}")
        # Clear faults and flush -> queued event delivers cleanly.
        _post_mock(f"{mock_url}/_mock/reset", {})
        if not rt.flush_reporter():
            raise AssertionError("reporter failed to recover after 5xx/429/garbage")
        if _get_mock_events_count(mock_url) < 1:
            raise AssertionError("recovered event not received at mock server")
        _reset_runtime()
        return "survived 503, 429, and garbage responses and recovered"

    def s_invalid_config() -> str:
        _reset_runtime()
        bad_configs = [
            "{not-json",
            json.dumps({"schema": "zasp.firewall.config/v99", "version": 1, "enabled": True}),
            json.dumps(
                {
                    "schema": "zasp.firewall.config/v1",
                    "version": 2,
                    "enabled": True,
                    "event_buffer_capacity": 0,
                }
            ),
            json.dumps(
                {
                    "schema": "zasp.firewall.config/v1",
                    "version": 3,
                    "enabled": True,
                    "reporting": {"heartbeat_seconds": 1},
                }
            ),
        ]
        for raw in bad_configs:
            rejected = False
            try:
                rt.swap_config_json(raw)
            except (ValueError, RuntimeError):
                rejected = True
            if not rejected:
                raise AssertionError(f"invalid config was accepted: {raw}")
        # Prior valid block policy must still work.
        s_atk, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        s_ok, _ = asyncio.run(_asgi_get(app, "/users/safe", {"name": "alice"}))
        if s_atk != 403 or s_ok != 200:
            raise AssertionError(f"post invalid-config statuses: {s_atk}, {s_ok}")
        return "4 malformed configs rejected; previous policy intact"

    def s_full_buffer() -> str:
        _reset_runtime()
        rt.stop_reporter()
        rt.drain_event_batch(1000)
        start_dropped = rt.dropped_events()
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (n TEXT)")
        ctx = RequestContext(
            request_id="req_flood",
            method="GET",
            route="/flood",
            inputs=[("query", "n", "' OR 1=1 --")],
        )
        tok = set_request_context(ctx)
        try:
            for _ in range(1300):
                try:
                    conn.execute("SELECT n FROM t WHERE n = '' OR 1=1 --'")
                except zasp_firewall.FirewallBlockedError:
                    pass
        finally:
            reset_request_context(tok)
            conn.close()
        buffered = rt.buffered_events()
        dropped_delta = rt.dropped_events() - start_dropped
        if buffered != 1000 or dropped_delta < 300:
            raise AssertionError(
                f"unexpected buffer state: buffered={buffered}, dropped={dropped_delta}"
            )
        # Drain cleanly so later tests start fresh.
        while rt.buffered_events() > 0:
            rt.drain_event_batch(100)
        return f"bounded at {buffered} events with {dropped_delta} oldest dropped"

    def s_fork_after_start() -> str:
        if not hasattr(os, "fork"):
            return "fork not available on this OS"
        _post_mock(f"{mock_url}/_mock/reset", {})
        _reset_runtime(mock_url, token)
        rt.start_reporter()
        # Trigger one event in parent before fork.
        asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
        rt.flush_reporter()

        pid = os.fork()
        if pid == 0:
            try:
                rt.start_reporter()
                s_ok, _ = asyncio.run(_asgi_get(app, "/users/safe", {"name": "alice"}))
                s_atk, _ = asyncio.run(_asgi_get(app, "/users/search", {"name": "' OR '1'='1"}))
                if s_ok != 200 or s_atk != 403:
                    os._exit(11)
                rt.flush_reporter()
                rt.stop_reporter()
                os._exit(0)
            except BaseException:
                os._exit(12)
        else:
            deadline = time.monotonic() + 10.0
            exit_code: int | None = None
            while time.monotonic() < deadline:
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
                    break
                time.sleep(0.05)
            rt.stop_reporter()
            _reset_runtime()
            if exit_code is None:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
                raise AssertionError("forked child deadlocked/timed out")
            if exit_code != 0:
                raise AssertionError(f"forked child exited with code {exit_code}")
            if _get_mock_events_count(mock_url) < 2:
                raise AssertionError("parent + child events did not both reach mock server")
            return "forked child ran without deadlock and flushed events cleanly"

    for sid, fn in [
        ("py_detector_panic_all_rules", s_detector_panics),
        ("py_check_deadline_exceeded", s_deadline),
        ("py_circuit_breaker_isolation", s_circuit_breaker),
        ("py_kill_switch_live_and_env", s_kill_switch),
        ("py_unsupported_driver_version", s_unsupported_version),
        ("py_zasp_server_down", s_zasp_down),
        ("py_zasp_server_slow_hanging", s_zasp_slow),
        ("py_zasp_server_5xx_429_garbage", s_zasp_faults),
        ("py_invalid_config_swap", s_invalid_config),
        ("py_full_event_buffer", s_full_buffer),
        ("py_fork_after_start", s_fork_after_start),
    ]:
        results.append(_scenario(sid, fn))

    return results


def main() -> int:
    mock_url = os.environ["CHAOS_MOCK_URL"]
    closed_url = os.environ["CHAOS_CLOSED_URL"]
    token = os.environ["CHAOS_TOKEN"]
    scenarios = run_python_chaos(mock_url, closed_url, token)
    print(json.dumps({"scenarios": scenarios}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
