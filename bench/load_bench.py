"""Interleaved with-and-without sample-app load and RSS overhead benchmark (Gate 2).

Spawns two identical servers side-by-side (baseline vs protected) in the SAME run and
runs tightly interleaved per-cycle A/B traffic on persistent keep-alive connections so
CPU frequency scaling, thermal drift, and background noise cancel out across both arms.
Measures:
- `added_request_p99_ms`: added P99 request latency (protected - baseline)
- `throughput_loss`: relative throughput loss `(base_rps - prot_rps) / base_rps`
- `added_memory_mb`: steady-state RSS delta (protected - baseline) after warmup & traffic
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

WORKLOAD: list[tuple[str, str, bytes | None]] = [
    ("GET", "/users/safe?name=alice", None),
    ("GET", "/users/search?name=alice", None),
    ("POST", "/orders/search", b'{"filters":{"name":"alice"}}'),
    ("GET", "/users/safe?name=O%27Brien", None),
]

_HEADERS_JSON = {"Content-Type": "application/json", "Connection": "keep-alive"}
_HEADERS_GET = {"Connection": "keep-alive"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _process_rss_mb(pid: int) -> float:
    """Return current resident set size (MB) of `pid` using `/proc` or `ps`."""
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.exists():
        for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                kb = float(line.split()[1])
                return round(kb / 1024.0, 2)
    try:
        res = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            kb = float(res.stdout.strip().splitlines()[0])
            return round(kb / 1024.0, 2)
    except OSError:
        pass
    return 0.0


def _wait_ready(port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"benchmark server on port {port} did not become ready in {timeout_s}s")


def _verify_protection_active(port: int) -> None:
    """Sanity-check that the protected server actually blocks a real SQLi attack (403)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    conn.request("GET", "/users/search?name=alice%27%20OR%201=1--")
    resp = conn.getresponse()
    resp.read()
    conn.close()
    if resp.status != 403:
        raise RuntimeError(
            f"protected benchmark server on port {port} returned {resp.status} instead of 403"
        )


def _run_cycle(conn: http.client.HTTPConnection) -> tuple[list[float], float]:
    """Execute one full 4-request workload cycle over an open keep-alive connection."""
    lats: list[float] = []
    t_start = time.perf_counter()
    for method, path, body in WORKLOAD:
        t0 = time.perf_counter()
        conn.request(method, path, body=body, headers=_HEADERS_JSON if body else _HEADERS_GET)
        resp = conn.getresponse()
        resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if resp.status != 200:
            raise RuntimeError(f"unexpected HTTP {resp.status} on {method} {path}")
        lats.append(elapsed_ms)
    return lats, time.perf_counter() - t_start


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))
    return sorted_vals[idx]


def _benchmark_pair(
    name: str,
    base_cmd: list[str],
    prot_cmd: list[str],
    base_port: int,
    prot_port: int,
    *,
    base_env: dict[str, str],
    prot_env: dict[str, str],
    warmup_cycles: int,
    measured_cycles: int,
) -> dict[str, Any]:
    base_proc = subprocess.Popen(
        base_cmd,
        cwd=str(REPO_ROOT),
        env=base_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    prot_proc = subprocess.Popen(
        prot_cmd,
        cwd=str(REPO_ROOT),
        env=prot_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    base_conn: http.client.HTTPConnection | None = None
    prot_conn: http.client.HTTPConnection | None = None
    try:
        _wait_ready(base_port)
        _wait_ready(prot_port)
        _verify_protection_active(prot_port)

        base_conn = http.client.HTTPConnection("127.0.0.1", base_port, timeout=5.0)
        prot_conn = http.client.HTTPConnection("127.0.0.1", prot_port, timeout=5.0)

        # Interleaved warmup ensures both V8 TurboFan / CPython specializer and OS cores warm up.
        for c in range(warmup_cycles):
            if c % 2 == 0:
                _run_cycle(base_conn)
                _run_cycle(prot_conn)
            else:
                _run_cycle(prot_conn)
                _run_cycle(base_conn)

        base_lats: list[float] = []
        prot_lats: list[float] = []
        paired_losses: list[float] = []
        paired_p99_deltas: list[float] = []
        base_time_s = 0.0
        prot_time_s = 0.0

        bucket_size = 16
        bucket_base_s = 0.0
        bucket_prot_s = 0.0
        bucket_base_lats: list[float] = []
        bucket_prot_lats: list[float] = []
        bucket_count = 0

        for c in range(measured_cycles):
            if c % 2 == 0:
                bl, bt = _run_cycle(base_conn)
                pl, pt = _run_cycle(prot_conn)
            else:
                pl, pt = _run_cycle(prot_conn)
                bl, bt = _run_cycle(base_conn)
            base_lats.extend(bl)
            prot_lats.extend(pl)
            bucket_base_lats.extend(bl)
            bucket_prot_lats.extend(pl)
            base_time_s += bt
            prot_time_s += pt
            bucket_base_s += bt
            bucket_prot_s += pt
            bucket_count += 1
            if bucket_count == bucket_size:
                b_rps = (bucket_size * len(WORKLOAD)) / max(bucket_base_s, 1e-6)
                p_rps = (bucket_size * len(WORKLOAD)) / max(bucket_prot_s, 1e-6)
                paired_losses.append((b_rps - p_rps) / max(b_rps, 1e-6))
                bucket_base_lats.sort()
                bucket_prot_lats.sort()
                paired_p99_deltas.append(
                    _percentile(bucket_prot_lats, 0.99) - _percentile(bucket_base_lats, 0.99)
                )
                bucket_base_s = 0.0
                bucket_prot_s = 0.0
                bucket_base_lats.clear()
                bucket_prot_lats.clear()
                bucket_count = 0

        base_rss_mb = _process_rss_mb(base_proc.pid)
        prot_rss_mb = _process_rss_mb(prot_proc.pid)

        total_reqs = measured_cycles * len(WORKLOAD)
        base_lats.sort()
        prot_lats.sort()
        paired_losses.sort()
        paired_p99_deltas.sort()
        base_p50 = _percentile(base_lats, 0.50)
        prot_p50 = _percentile(prot_lats, 0.50)
        base_p99 = _percentile(base_lats, 0.99)
        prot_p99 = _percentile(prot_lats, 0.99)
        base_rps = total_reqs / max(base_time_s, 1e-6)
        prot_rps = total_reqs / max(prot_time_s, 1e-6)
        throughput_loss = (
            max(0.0, float(statistics.median(paired_losses))) if paired_losses else 0.0
        )
        added_p99 = (
            max(0.0, float(statistics.median(paired_p99_deltas))) if paired_p99_deltas else 0.0
        )
        added_rss = max(0.0, prot_rss_mb - base_rss_mb)

        return {
            "app": name,
            "requests_per_arm": total_reqs,
            "baseline_p50_ms": round(base_p50, 3),
            "protected_p50_ms": round(prot_p50, 3),
            "baseline_p99_ms": round(base_p99, 3),
            "protected_p99_ms": round(prot_p99, 3),
            "added_request_p99_ms": round(added_p99, 3),
            "baseline_rps": round(base_rps, 1),
            "protected_rps": round(prot_rps, 1),
            "throughput_loss": round(throughput_loss, 4),
            "baseline_rss_mb": base_rss_mb,
            "protected_rss_mb": prot_rss_mb,
            "added_memory_mb": round(added_rss, 2),
        }
    finally:
        for conn in (base_conn, prot_conn):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        for proc in (base_proc, prot_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)


def measure_load(tier: str = "verify") -> dict[str, Any]:
    """Run interleaved Python FastAPI + Node Express load & memory benchmarks."""
    warmup_cycles = 120 if tier == "release" else 80
    measured_cycles = 288 if tier == "release" else 224

    py_env = os.environ.copy()
    py_env.pop("ZASP_URL", None)
    py_env.pop("ZASP_TOKEN", None)
    py_env["PYTHONPATH"] = str(REPO_ROOT)

    py_base_port = _free_port()
    py_prot_port = _free_port()
    py_res = _benchmark_pair(
        "python_fastapi",
        [
            sys.executable,
            str(REPO_ROOT / "bench" / "py_app_server.py"),
            "--port",
            str(py_base_port),
        ],
        [
            sys.executable,
            str(REPO_ROOT / "bench" / "py_app_server.py"),
            "--protected",
            "--port",
            str(py_prot_port),
        ],
        py_base_port,
        py_prot_port,
        base_env=py_env,
        prot_env={**py_env, "ZASP_FIREWALL_MODE": "block"},
        warmup_cycles=warmup_cycles,
        measured_cycles=measured_cycles,
    )

    nd_base_port = _free_port()
    nd_prot_port = _free_port()
    nd_env_base = os.environ.copy()
    nd_env_base.pop("ZASP_URL", None)
    nd_env_base.pop("ZASP_TOKEN", None)

    nd_server = str(REPO_ROOT / "bench" / "node_app_server.mjs")
    nd_register = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve().as_uri()
    nd_res = _benchmark_pair(
        "node_express",
        ["node", nd_server],
        ["node", "--import", nd_register, nd_server],
        nd_base_port,
        nd_prot_port,
        base_env={**nd_env_base, "PORT": str(nd_base_port)},
        prot_env={**nd_env_base, "PORT": str(nd_prot_port), "ZASP_FIREWALL_MODE": "block"},
        warmup_cycles=warmup_cycles,
        measured_cycles=measured_cycles,
    )
    return {"python": py_res, "node": nd_res}


if __name__ == "__main__":
    print(json.dumps(measure_load("verify"), indent=2))
