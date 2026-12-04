"""Gate 2: Performance thresholds and regression checks against baseline."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from evals.gates.common import GateResult, load_json, python_executable, repo_root, run_cmd

METRIC_THRESHOLD_MAP = [
    ("no_input_allow_path_ns", "no_input_allow_path_ns_max"),
    ("classic_check_4kb_p99_us", "classic_check_4kb_p99_us_max"),
    ("llm_scan_32kb_p99_us", "llm_scan_32kb_p99_us_max"),
    ("added_request_p99_ms", "added_request_p99_ms_max"),
    ("throughput_loss", "throughput_loss_max"),
    ("added_memory_mb", "added_memory_mb_max"),
]


def run_gate(
    thresholds: dict[str, Any],
    tier: str = "verify",
    changed_only: bool = False,
) -> GateResult:
    """Execute Gate 2 performance benchmarks when enabled."""
    _ = changed_only
    gate_cfg = thresholds.get("g2_performance", {})
    if not gate_cfg.get("enabled", False):
        return GateResult(id="g2_performance", enabled=False, passed=True)

    root = repo_root()
    bench_script = root / "bench" / "run.py"
    if not bench_script.exists():
        return GateResult(
            id="g2_performance",
            enabled=True,
            passed=False,
            worst_cases=["bench/run.py:missing"],
            details=["bench/run.py not found while g2_performance is enabled"],
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        out_file = Path(tmpdir) / "bench.json"
        res = run_cmd(
            [python_executable(), str(bench_script), "--tier", tier, "--report", str(out_file)],
            cwd=root,
            env={"PYTHONPATH": str(root)},
            timeout=600,
        )
        if res.returncode != 0 or not out_file.exists():
            return GateResult(
                id="g2_performance",
                enabled=True,
                passed=False,
                worst_cases=["bench:failed"],
                details=[res.combined[-600:] or "benchmark runner failed"],
            )
        measured = json.loads(out_file.read_text(encoding="utf-8"))

    baseline_perf: dict[str, Any] = {}
    baseline_path = root / "evals" / "baseline.json"
    if baseline_path.exists():
        baseline_perf = load_json(baseline_path).get("performance", {})

    regression_max = float(gate_cfg["regression_vs_baseline_max"])
    metrics: dict[str, dict[str, Any]] = {}
    worst: list[str] = []
    details: list[str] = []
    passed = True

    for metric_key, threshold_key in METRIC_THRESHOLD_MAP:
        if metric_key not in measured or measured[metric_key] is None:
            continue
        val = float(measured[metric_key])
        limit = float(gate_cfg[threshold_key])
        metrics[metric_key] = {"value": val, "max": limit}
        if val > limit:
            passed = False
            worst.append(f"perf:{metric_key}")
            details.append(f"{metric_key}={val} exceeds max {limit}")
        base_val = baseline_perf.get(metric_key)
        if isinstance(base_val, (int, float)) and base_val > 0:
            regression = (val - float(base_val)) / float(base_val)
            if regression > regression_max:
                passed = False
                worst.append(f"regression:{metric_key}")
                details.append(f"{metric_key} regressed {regression:.2%} > {regression_max:.2%}")

    onnx_cfg = gate_cfg.get("onnx", {})
    if onnx_cfg.get("enabled", False):
        for m_key, t_key in (("onnx_p99_ms", "p99_ms_max"), ("onnx_memory_mb", "memory_mb_max")):
            if m_key in measured and measured[m_key] is not None:
                val = float(measured[m_key])
                limit = float(onnx_cfg[t_key])
                metrics[m_key] = {"value": val, "max": limit}
                if val > limit:
                    passed = False
                    worst.append(f"perf:{m_key}")

    return GateResult(
        id="g2_performance",
        enabled=True,
        passed=passed,
        metrics=metrics,
        worst_cases=worst[:5],
        details=details[:10],
    )
