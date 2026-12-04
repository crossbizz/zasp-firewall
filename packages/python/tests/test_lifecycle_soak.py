"""Lifecycle, prefork, live reload under load, and bounded shutdown tests (Task 7.3)."""

from __future__ import annotations

import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from tools.mock_zasp.server import MockZaspServer

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.runtime import get_runtime


@pytest.fixture(autouse=True)
def _cleanup_runtime_after_soak(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield
    monkeypatch.undo()
    runtime = get_runtime()
    runtime.stop_policy_watcher()
    runtime.stop_reporter(flush=False)
    runtime._reporter = None
    while runtime.buffered_events() > 0:
        runtime.drain_event_batch(1000)
    runtime.reload_env_config()


def _start_hanging_http_server() -> tuple[socket.socket, int, threading.Event, threading.Thread]:
    """Local TCP listener that accepts connections and stalls without responding."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.1)
    port = int(srv.getsockname()[1])
    stop_evt = threading.Event()
    conns: list[socket.socket] = []

    def _accept_loop() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                conns.append(conn)
            except TimeoutError:
                continue
            except OSError:
                break
        for c in conns:
            try:
                c.close()
            except OSError:
                pass
        try:
            srv.close()
        except OSError:
            pass

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    return srv, port, stop_evt, thread


def _trigger_sqli(conn: sqlite3.Connection, payload_val: str) -> str:
    ctx = RequestContext(method="GET", route="/users/search")
    ctx.add_input("query", "name", payload_val)
    tok = set_request_context(ctx)
    try:
        conn.execute(f"SELECT name FROM users WHERE name = '{payload_val}'").fetchall()
        return "allowed"
    except FirewallBlockedError:
        return "blocked"
    finally:
        reset_request_context(tok)


def test_shutdown_flushes_pending_events_under_500ms_when_zasp_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "zasp_sensor_v1.shutdown_healthy"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        monkeypatch.setenv("ZASP_URL", mock_zasp.url)
        monkeypatch.setenv("ZASP_TOKEN", token)
        monkeypatch.setenv("ZASP_FLUSH_INTERVAL_MS", "10000")
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)

        runtime = get_runtime()
        runtime.stop_reporter(flush=False)
        runtime.stop_policy_watcher()
        runtime.protected = False
        zasp_firewall.protect()

        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (name TEXT)")
        conn.execute("INSERT INTO users VALUES ('alice')")

        assert _trigger_sqli(conn, "alice") == "allowed"
        assert _trigger_sqli(conn, "' OR '1'='1") == "blocked"
        assert _trigger_sqli(conn, "' UNION SELECT 'x") == "blocked"
        conn.close()

        t0 = time.perf_counter()
        zasp_firewall.shutdown(timeout_ms=500)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert elapsed_ms <= 500.0, f"Healthy shutdown took {elapsed_ms:.1f}ms (> 500ms)"
        assert len(mock_zasp.state.events) >= 2


def test_shutdown_bounded_at_500ms_when_zasp_hangs(monkeypatch: pytest.MonkeyPatch) -> None:
    _, port, stop_evt, thread = _start_hanging_http_server()
    try:
        monkeypatch.setenv("ZASP_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("ZASP_TOKEN", "zasp_sensor_v1.shutdown_hang")
        monkeypatch.setenv("ZASP_FLUSH_INTERVAL_MS", "50")
        monkeypatch.delenv("ZASP_FIREWALL_POLICY_FILE", raising=False)

        runtime = get_runtime()
        runtime.stop_reporter(flush=False)
        runtime.stop_policy_watcher()
        runtime.protected = False
        zasp_firewall.protect()

        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (name TEXT)")
        conn.execute("INSERT INTO users VALUES ('alice')")
        assert _trigger_sqli(conn, "' OR '1'='1") == "blocked"
        conn.close()

        # Let background reporter attempt a stalled flush too.
        time.sleep(0.08)

        t0 = time.perf_counter()
        zasp_firewall.shutdown(timeout_ms=500)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert elapsed_ms <= 500.0, f"Stalled shutdown exceeded 500ms: {elapsed_ms:.1f}ms"
    finally:
        stop_evt.set()
        thread.join(timeout=1.0)


def test_live_policy_reload_under_concurrent_traffic(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    policy_file = tmp_path / "zasp-firewall.toml"
    policy_file.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")

    monkeypatch.delenv("ZASP_URL", raising=False)
    monkeypatch.delenv("ZASP_TOKEN", raising=False)
    monkeypatch.setenv("ZASP_FIREWALL_POLICY_FILE", str(policy_file))
    monkeypatch.setenv("ZASP_POLICY_POLL_INTERVAL_MS", "25")

    runtime = get_runtime()
    runtime.stop_reporter(flush=False)
    runtime.stop_policy_watcher()
    runtime.protected = False
    zasp_firewall.protect()

    stop_workers = threading.Event()
    errors: list[str] = []
    seen_blocked = 0
    seen_monitored = 0
    benign_ok = 0
    counter_lock = threading.Lock()

    def _worker() -> None:
        nonlocal seen_blocked, seen_monitored, benign_ok
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (name TEXT)")
        conn.execute("INSERT INTO users VALUES ('alice')")
        try:
            while not stop_workers.is_set():
                if _trigger_sqli(conn, "alice") != "allowed":
                    errors.append("benign_blocked")
                else:
                    with counter_lock:
                        benign_ok += 1
                res = _trigger_sqli(conn, "' OR '1'='1")
                with counter_lock:
                    if res == "blocked":
                        seen_blocked += 1
                    else:
                        seen_monitored += 1
                time.sleep(0.002)
        except Exception as exc:
            errors.append(f"worker_exc:{type(exc).__name__}:{exc}")
        finally:
            conn.close()

    workers = [threading.Thread(target=_worker, daemon=True) for _ in range(3)]
    for w in workers:
        w.start()

    try:
        transitions = [
            ('[firewall]\nmode = "monitor"\n', "reload"),
            ("not valid toml = = [\n", "error"),
            ('[firewall]\nmode = "block"\n', "reload"),
            ('[firewall]\nmode = "monitor"\n', "reload"),
            ("broken = [[[[\n", "error"),
            ('[firewall]\nmode = "block"\n', "reload"),
        ]
        for content, kind in transitions:
            prev_reloads = runtime.policy_reload_count
            prev_errors = runtime.policy_error_count
            policy_file.write_text(content, encoding="utf-8")
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if kind == "reload" and runtime.policy_reload_count > prev_reloads:
                    break
                if kind == "error" and runtime.policy_error_count > prev_errors:
                    break
                time.sleep(0.01)
            # Let worker threads execute traffic under the new effective policy.
            time.sleep(0.05)
    finally:
        stop_workers.set()
        for w in workers:
            w.join(timeout=2.0)
        zasp_firewall.shutdown(timeout_ms=500)

    assert errors == []
    assert benign_ok > 20
    assert seen_blocked > 0
    assert seen_monitored > 0
    assert runtime.effective_mode == "block"
    assert runtime.policy_error_count >= 2


def test_prefork_workers_block_attacks_and_flush_events_without_deadlock() -> None:
    """Run real multi-process workers (os.fork on POSIX, spawn on Windows) after protect()."""
    token = "zasp_sensor_v1.prefork_test"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "zasp-firewall.toml"
            policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")

            script = """
import os, sqlite3, sys
import zasp_firewall
from zasp_firewall.context import RequestContext, set_request_context, reset_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.runtime import get_runtime


def _run_worker(worker_idx, parent_id, need_protect):
    if need_protect:
        zasp_firewall.protect()
    rt = get_runtime()
    if rt.instance_id == parent_id:
        return 11
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice')")
    c_ok = RequestContext(method="GET", route=f"/worker/{worker_idx}")
    c_ok.add_input("query", "name", "alice")
    t1 = set_request_context(c_ok)
    try:
        rows = conn.execute("SELECT name FROM users WHERE name = 'alice'").fetchall()
        if len(rows) != 1:
            return 12
    finally:
        reset_request_context(t1)
    c_bad = RequestContext(method="GET", route=f"/worker/{worker_idx}")
    c_bad.add_input("query", "name", "' OR '1'='1")
    t2 = set_request_context(c_bad)
    blocked = False
    try:
        conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'").fetchall()
    except FirewallBlockedError:
        blocked = True
    finally:
        reset_request_context(t2)
    conn.close()
    if not blocked:
        return 13
    zasp_firewall.shutdown(timeout_ms=2000)
    return 0


def _spawn_entry(worker_idx, parent_id, out_queue):
    try:
        out_queue.put(_run_worker(worker_idx, parent_id, True))
    except Exception:
        out_queue.put(14)


if __name__ == "__main__":
    zasp_firewall.protect()
    parent_id = get_runtime().instance_id

    if hasattr(os, "fork"):
        pids = []
        for worker_idx in range(3):
            pid = os.fork()
            if pid == 0:
                try:
                    os._exit(_run_worker(worker_idx, parent_id, False))
                except Exception:
                    os._exit(14)
            pids.append(pid)
        for pid in pids:
            _, status = os.waitpid(pid, 0)
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                sys.exit(f"child {pid} failed with status {status}")
    else:
        import multiprocessing

        ctx = multiprocessing.get_context("spawn")
        q = ctx.Queue()
        procs = [
            ctx.Process(target=_spawn_entry, args=(i, parent_id, q))
            for i in range(3)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        codes = [q.get(timeout=5) for _ in range(3)]
        if any(p.exitcode != 0 for p in procs) or any(code != 0 for code in codes):
            sys.exit(f"spawn workers failed with codes {codes}")
    zasp_firewall.shutdown(timeout_ms=500)
"""
            env = os.environ.copy()
            env["ZASP_URL"] = mock_zasp.url
            env["ZASP_TOKEN"] = token
            env["ZASP_FIREWALL_POLICY_FILE"] = str(policy_path)
            env["ZASP_FLUSH_INTERVAL_MS"] = "50"
            script_path = Path(tmpdir) / "prefork_worker.py"
            script_path.write_text(script, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30.0,
                check=False,
            )
            assert proc.returncode == 0, f"Prefork script failed: {proc.stderr}"
            assert len(mock_zasp.state.events) >= 3
            assert mock_zasp.state.schema_violations == []


def test_atexit_flushes_pending_events_on_clean_interpreter_exit() -> None:
    """Verify Python atexit hook flushes pending events cleanly without calling shutdown()."""
    token = "zasp_sensor_v1.atexit_test"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        script = """
import sqlite3
import zasp_firewall
from zasp_firewall.context import RequestContext, set_request_context, reset_request_context
from zasp_firewall.errors import FirewallBlockedError

zasp_firewall.protect()
conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE users (name TEXT)")
ctx = RequestContext(method="GET", route="/users/search")
ctx.add_input("query", "name", "' OR '1'='1")
tok = set_request_context(ctx)
try:
    conn.execute("SELECT name FROM users WHERE name = '' OR '1'='1'").fetchall()
except FirewallBlockedError:
    pass
finally:
    reset_request_context(tok)
conn.close()
"""
        env = os.environ.copy()
        env["ZASP_URL"] = mock_zasp.url
        env["ZASP_TOKEN"] = token
        env["ZASP_FLUSH_INTERVAL_MS"] = "60000"
        env.pop("ZASP_FIREWALL_POLICY_FILE", None)

        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert proc.returncode == 0, f"atexit subprocess failed: {proc.stderr}"
        assert len(mock_zasp.state.events) >= 1
        assert elapsed_ms < 4000.0
