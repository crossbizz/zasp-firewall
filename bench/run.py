"""Unified Gate 2 performance benchmark runner (`microbench` + interleaved load + ONNX).

Usage:
    python bench/run.py --tier verify --report /tmp/bench.json
    python bench/run.py --tier release --report /tmp/bench.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.load_bench import measure_load  # noqa: E402
from bench.onnx_eval import measure_node as measure_onnx_node  # noqa: E402
from bench.onnx_eval import measure_python as measure_onnx_python  # noqa: E402


def _microbench_binary_path() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    return REPO_ROOT / "target" / "release" / "examples" / f"microbench{suffix}"


def run_rust_microbench(tier: str) -> dict[str, Any]:
    """Build (if needed) and execute the release Rust microbenchmark binary."""
    build = subprocess.run(
        ["cargo", "build", "--release", "-p", "zasp-core", "--example", "microbench"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0:
        raise RuntimeError(f"failed to build microbench example:\n{build.stderr}")

    binary = _microbench_binary_path()
    cmd = [str(binary)]
    if tier == "release":
        cmd.append("--release-tier")
    run = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(f"microbench failed:\n{run.stderr}")
    return json.loads(run.stdout)


def run_onnx_bench() -> dict[str, Any]:
    """Measure Python and Node optional ONNX classifier P99 latency and RSS overhead."""
    py_res = measure_onnx_python()
    nd_res = measure_onnx_node()
    return {
        "onnx_p99_ms": round(max(float(py_res["p99_ms"]), float(nd_res["p99_ms"])), 3),
        "onnx_memory_mb": round(
            max(float(py_res["rss_overhead_mb"]), float(nd_res["rss_overhead_mb"])),
            2,
        ),
        "python": {
            "p50_ms": py_res["p50_ms"],
            "p99_ms": py_res["p99_ms"],
            "rss_overhead_mb": py_res["rss_overhead_mb"],
            "recall": py_res["recall"],
            "fpr": py_res["fpr"],
        },
        "node": {
            "p50_ms": nd_res["p50_ms"],
            "p99_ms": nd_res["p99_ms"],
            "rss_overhead_mb": nd_res["rss_overhead_mb"],
            "recall": nd_res["recall"],
            "fpr": nd_res["fpr"],
        },
    }


def run_benchmarks(tier: str) -> dict[str, Any]:
    """Execute all Gate 2 benchmark suites and assemble the Gate 2 report dictionary."""
    started = time.perf_counter()
    micro = run_rust_microbench(tier)
    load = measure_load(tier)
    onnx = run_onnx_bench()

    py_load = load["python"]
    nd_load = load["node"]

    added_p99_ms = round(
        max(float(py_load["added_request_p99_ms"]), float(nd_load["added_request_p99_ms"])),
        3,
    )
    throughput_loss = round(
        max(float(py_load["throughput_loss"]), float(nd_load["throughput_loss"])),
        4,
    )
    added_memory_mb = round(
        max(float(py_load["added_memory_mb"]), float(nd_load["added_memory_mb"])),
        2,
    )

    elapsed_s = round(time.perf_counter() - started, 2)
    return {
        "tier": tier,
        "elapsed_seconds": elapsed_s,
        "no_input_allow_path_ns": float(micro["no_input_allow_path_ns"]),
        "classic_check_4kb_p99_us": float(micro["classic_check_4kb_p99_us"]),
        "llm_scan_32kb_p99_us": float(micro["llm_scan_32kb_p99_us"]),
        "added_request_p99_ms": added_p99_ms,
        "throughput_loss": throughput_loss,
        "added_memory_mb": added_memory_mb,
        "onnx_p99_ms": float(onnx["onnx_p99_ms"]),
        "onnx_memory_mb": float(onnx["onnx_memory_mb"]),
        "breakdown": {
            "microbench": micro,
            "load": load,
            "onnx": onnx,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run zasp-firewall Gate 2 benchmarks")
    parser.add_argument("--tier", choices=["verify", "release"], default="verify")
    parser.add_argument("--report", default=None, help="Output JSON report file path")
    args = parser.parse_args(argv)

    report = run_benchmarks(args.tier)
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        out_path = Path(args.report)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    print(serialized, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
