#!/usr/bin/env python3
"""24-hour soak test harness for Python and Node zasp-firewall sample apps (Task 7.3).

Drives sustained traffic (99% benign, 1% attack) against protected Python FastAPI and
Node Express apps wired to a local MockZaspServer, sampling RSS memory, thread count,
and open file descriptors to detect leaks or drift.

Usage:
    python bench/soak.py --duration 86400 --report bench/soak-report.json
    python bench/soak.py --duration 60
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.mock_zasp.server import MockZaspServer  # noqa: E402

BENIGN_REQUESTS: tuple[tuple[str, str, bytes | None, dict[str, str]], ...] = (
    ("GET", "/users/search?name=alice", None, {}),
    ("GET", "/users/safe?name=O%27Brien", None, {}),
    (
        "POST",
        "/orders/search",
        b'{"filters":{"name":"bob","status":"paid"}}',
        {"Content-Type": "application/json"},
    ),
    ("GET", "/users/search?name=customer_042", None, {}),
)

ATTACK_PATHS: tuple[str, ...] = (
    "/users/search?" + urllib.parse.urlencode({"name": "' OR '1'='1"}),
    "/users/search?" + urllib.parse.urlencode({"name": "alice' UNION SELECT 1,2,3,4,5,6,7,8,9--"}),
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return
        except Exception:
            time.sleep(0.05)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    raise RuntimeError(f"Server on port {port} did not become ready within {timeout_s}s")


def _sample_process_metrics(pid: int) -> dict[str, Any]:
    """Sample RSS (MB), thread count, and open file descriptors cross-platform."""
    rss_mb = 0.0
    threads = 0
    fds = 0

    proc_status = Path(f"/proc/{pid}/status")
    proc_fd = Path(f"/proc/{pid}/fd")
    if proc_status.exists():
        text = proc_status.read_text(encoding="utf-8", errors="ignore")
        m_rss = re.search(r"^VmRSS:\s+(\d+)\s+kB", text, re.MULTILINE)
        if m_rss:
            rss_mb = int(m_rss.group(1)) / 1024.0
        m_thr = re.search(r"^Threads:\s+(\d+)", text, re.MULTILINE)
        if m_thr:
            threads = int(m_thr.group(1))
        if proc_fd.exists():
            try:
                fds = len(list(proc_fd.iterdir()))
            except OSError:
                fds = 0
    else:
        ps_rss = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        if ps_rss.returncode == 0 and ps_rss.stdout.strip().isdigit():
            rss_mb = int(ps_rss.stdout.strip()) / 1024.0

        ps_thr = subprocess.run(
            ["ps", "-M", "-p", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        if ps_thr.returncode == 0:
            lines = [ln for ln in ps_thr.stdout.splitlines() if ln.strip()]
            threads = max(1, len(lines) - 1)

        lsof_proc = subprocess.run(
            ["lsof", "-n", "-P", "-p", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        if lsof_proc.returncode == 0:
            fds = max(0, len(lsof_proc.stdout.splitlines()) - 1)

    return {"rss_mb": round(rss_mb, 2), "threads": threads, "fds": fds}


def _send_request(
    conn: http.client.HTTPConnection,
    port: int,
    method: str,
    path: str,
    body: bytes | None,
    headers: dict[str, str],
) -> tuple[http.client.HTTPConnection, int]:
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return conn, resp.status
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        fresh = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        fresh.request(method, path, body=body, headers=headers)
        resp = fresh.getresponse()
        resp.read()
        return fresh, resp.status


def run_soak(duration_s: float = 86400.0, sample_interval_s: float = 5.0) -> dict[str, Any]:
    """Run sustained 99% benign / 1% attack soak against protected Python and Node apps."""
    token = "zasp_sensor_v1.soak_harness_token"
    py_port = _free_port()
    node_port = _free_port()

    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        base_env = os.environ.copy()
        base_env["PYTHONPATH"] = str(REPO_ROOT)
        base_env["ZASP_URL"] = mock_zasp.url
        base_env["ZASP_TOKEN"] = token
        base_env["ZASP_FLUSH_INTERVAL_MS"] = "500"
        base_env["ZASP_HEARTBEAT_INTERVAL_MS"] = "5000"

        py_proc = subprocess.Popen(
            [
                sys.executable,
                str(REPO_ROOT / "bench" / "py_app_server.py"),
                "--port",
                str(py_port),
                "--protected",
            ],
            cwd=REPO_ROOT,
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        node_env = dict(base_env)
        node_env["PORT"] = str(node_port)
        node_proc = subprocess.Popen(
            [
                "node",
                "--import",
                str(REPO_ROOT / "packages" / "node" / "dist" / "register.js"),
                str(REPO_ROOT / "bench" / "node_app_server.mjs"),
            ],
            cwd=REPO_ROOT,
            env=node_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

        py_conn: http.client.HTTPConnection | None = None
        node_conn: http.client.HTTPConnection | None = None
        try:
            _wait_ready(py_port)
            _wait_ready(node_port)
            py_conn = http.client.HTTPConnection("127.0.0.1", py_port, timeout=5.0)
            node_conn = http.client.HTTPConnection("127.0.0.1", node_port, timeout=5.0)

            # Warmup phase (stabilize JIT, caches, and connection pools before baseline sample).
            warmup_end = time.monotonic() + min(3.0, max(0.5, duration_s * 0.1))
            w_idx = 0
            while time.monotonic() < warmup_end:
                method, path, body, hdrs = BENIGN_REQUESTS[w_idx % len(BENIGN_REQUESTS)]
                py_conn, st_p = _send_request(py_conn, py_port, method, path, body, hdrs)
                node_conn, st_n = _send_request(node_conn, node_port, method, path, body, hdrs)
                if st_p != 200 or st_n != 200:
                    raise RuntimeError(f"Warmup failed: py={st_p}, node={st_n}")
                w_idx += 1

            py_start = _sample_process_metrics(py_proc.pid)
            node_start = _sample_process_metrics(node_proc.pid)
            samples: list[dict[str, Any]] = []

            t0 = time.monotonic()
            deadline = t0 + duration_s
            next_sample = t0 + sample_interval_s

            stats = {
                "python": {
                    "benign_ok": 0,
                    "benign_errors": 0,
                    "attacks_blocked": 0,
                    "attacks_missed": 0,
                },
                "node": {
                    "benign_ok": 0,
                    "benign_errors": 0,
                    "attacks_blocked": 0,
                    "attacks_missed": 0,
                },
            }

            req_idx = 0
            while time.monotonic() < deadline:
                is_attack = req_idx % 100 == 50  # exact 1% attack traffic
                if is_attack:
                    atk_path = ATTACK_PATHS[(req_idx // 100) % len(ATTACK_PATHS)]
                    py_conn, st_p = _send_request(py_conn, py_port, "GET", atk_path, None, {})
                    node_conn, st_n = _send_request(node_conn, node_port, "GET", atk_path, None, {})
                    stats["python"]["attacks_blocked" if st_p == 403 else "attacks_missed"] += 1
                    stats["node"]["attacks_blocked" if st_n == 403 else "attacks_missed"] += 1
                else:
                    method, path, body, hdrs = BENIGN_REQUESTS[req_idx % len(BENIGN_REQUESTS)]
                    py_conn, st_p = _send_request(py_conn, py_port, method, path, body, hdrs)
                    node_conn, st_n = _send_request(node_conn, node_port, method, path, body, hdrs)
                    stats["python"]["benign_ok" if st_p == 200 else "benign_errors"] += 1
                    stats["node"]["benign_ok" if st_n == 200 else "benign_errors"] += 1

                req_idx += 1
                now = time.monotonic()
                if now >= next_sample:
                    samples.append(
                        {
                            "elapsed_s": round(now - t0, 1),
                            "python": _sample_process_metrics(py_proc.pid),
                            "node": _sample_process_metrics(node_proc.pid),
                        }
                    )
                    next_sample = now + sample_interval_s

            elapsed_s = max(0.001, time.monotonic() - t0)
            py_end = _sample_process_metrics(py_proc.pid)
            node_end = _sample_process_metrics(node_proc.pid)

            py_rss_delta = round(py_end["rss_mb"] - py_start["rss_mb"], 2)
            node_rss_delta = round(node_end["rss_mb"] - node_start["rss_mb"], 2)
            py_thr_delta = py_end["threads"] - py_start["threads"]
            node_thr_delta = node_end["threads"] - node_start["threads"]
            py_fd_delta = py_end["fds"] - py_start["fds"]
            node_fd_delta = node_end["fds"] - node_start["fds"]

            # Measure graceful shutdown latency for both apps.
            t_shut_py = time.perf_counter()
            py_proc.terminate()
            py_proc.wait(timeout=5.0)
            py_shutdown_ms = round((time.perf_counter() - t_shut_py) * 1000.0, 2)

            t_shut_node = time.perf_counter()
            node_proc.terminate()
            node_proc.wait(timeout=5.0)
            node_shutdown_ms = round((time.perf_counter() - t_shut_node) * 1000.0, 2)

            passed = (
                stats["python"]["benign_errors"] == 0
                and stats["node"]["benign_errors"] == 0
                and stats["python"]["attacks_missed"] == 0
                and stats["node"]["attacks_missed"] == 0
                and py_rss_delta <= 50.0
                and node_rss_delta <= 50.0
                and py_thr_delta <= 4
                and node_thr_delta <= 4
                and py_fd_delta <= 16
                and node_fd_delta <= 16
                and len(mock_zasp.state.schema_violations) == 0
                and len(mock_zasp.state.canary_hits) == 0
            )

            return {
                "passed": passed,
                "duration_seconds": round(elapsed_s, 2),
                "total_requests_per_app": req_idx,
                "rps_per_app": round(req_idx / elapsed_s, 1),
                "python": {
                    **stats["python"],
                    "rss_start_mb": py_start["rss_mb"],
                    "rss_end_mb": py_end["rss_mb"],
                    "rss_delta_mb": py_rss_delta,
                    "threads_start": py_start["threads"],
                    "threads_end": py_end["threads"],
                    "threads_delta": py_thr_delta,
                    "fds_start": py_start["fds"],
                    "fds_end": py_end["fds"],
                    "fds_delta": py_fd_delta,
                    "shutdown_ms": py_shutdown_ms,
                },
                "node": {
                    **stats["node"],
                    "rss_start_mb": node_start["rss_mb"],
                    "rss_end_mb": node_end["rss_mb"],
                    "rss_delta_mb": node_rss_delta,
                    "threads_start": node_start["threads"],
                    "threads_end": node_end["threads"],
                    "threads_delta": node_thr_delta,
                    "fds_start": node_start["fds"],
                    "fds_end": node_end["fds"],
                    "fds_delta": node_fd_delta,
                    "shutdown_ms": node_shutdown_ms,
                },
                "mock_zasp": {
                    "events_received": len(mock_zasp.state.events),
                    "heartbeats_received": len(mock_zasp.state.heartbeats),
                    "schema_violations": len(mock_zasp.state.schema_violations),
                    "canary_hits": len(mock_zasp.state.canary_hits),
                },
                "samples_collected": len(samples),
            }
        finally:
            for conn in (py_conn, node_conn):
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            for proc in (py_proc, node_proc):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)


def main() -> int:
    parser = argparse.ArgumentParser(description="zasp-firewall 24h soak harness")
    parser.add_argument(
        "--duration",
        type=float,
        default=86400.0,
        help="Soak duration in seconds (default: 86400 = 24 hours)",
    )
    parser.add_argument(
        "--sample-interval",
        type=float,
        default=5.0,
        help="Process metrics sampling interval in seconds",
    )
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON report path")
    args = parser.parse_args()

    report = run_soak(duration_s=args.duration, sample_interval_s=args.sample_interval)
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(serialized, encoding="utf-8")
    sys.stdout.write(serialized)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
