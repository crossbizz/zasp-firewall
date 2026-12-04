"""Unit tests for Gate 2 performance thresholds and baseline regression enforcement."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from evals.gates import g2_performance
from evals.gates.common import CommandResult

_THRESHOLDS: dict[str, Any] = {
    "g2_performance": {
        "enabled": True,
        "no_input_allow_path_ns_max": 1000,
        "classic_check_4kb_p99_us_max": 50,
        "llm_scan_32kb_p99_us_max": 1000,
        "added_request_p99_ms_max": 1.0,
        "throughput_loss_max": 0.03,
        "added_memory_mb_max": 30,
        "regression_vs_baseline_max": 0.10,
        "onnx": {"enabled": True, "p99_ms_max": 25, "memory_mb_max": 150},
    }
}

_PASSING_METRICS: dict[str, float] = {
    "no_input_allow_path_ns": 120.0,
    "classic_check_4kb_p99_us": 18.5,
    "llm_scan_32kb_p99_us": 420.0,
    "added_request_p99_ms": 0.35,
    "throughput_loss": 0.012,
    "added_memory_mb": 11.4,
    "onnx_p99_ms": 0.45,
    "onnx_memory_mb": 52.0,
}


def _patch_gate2_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    measured: dict[str, float],
    baseline_perf: dict[str, float | None],
) -> None:
    (tmp_path / "bench").mkdir(parents=True, exist_ok=True)
    (tmp_path / "bench" / "run.py").write_text("# stub\n", encoding="utf-8")
    (tmp_path / "evals").mkdir(parents=True, exist_ok=True)
    (tmp_path / "evals" / "baseline.json").write_text(
        json.dumps({"schema": "zasp.evals.baseline/v1", "performance": baseline_perf}),
        encoding="utf-8",
    )

    def _fake_run_cmd(cmd: list[str], **_kwargs: Any) -> CommandResult:
        report_idx = cmd.index("--report") + 1
        Path(cmd[report_idx]).write_text(json.dumps(measured), encoding="utf-8")
        return CommandResult(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(g2_performance, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(g2_performance, "run_cmd", _fake_run_cmd)


def test_g2_passes_when_metrics_within_thresholds_and_baseline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    baseline = {k: v for k, v in _PASSING_METRICS.items() if not k.startswith("onnx_")}
    _patch_gate2_env(monkeypatch, tmp_path, _PASSING_METRICS, baseline)

    res = g2_performance.run_gate(_THRESHOLDS, tier="verify")
    assert res.enabled is True
    assert res.passed is True
    assert res.worst_cases == []
    assert res.metrics["classic_check_4kb_p99_us"]["value"] == 18.5
    assert res.metrics["onnx_p99_ms"]["value"] == 0.45


@pytest.mark.parametrize(
    ("metric_key", "bad_value"),
    [
        ("no_input_allow_path_ns", 1500.0),
        ("classic_check_4kb_p99_us", 65.0),
        ("llm_scan_32kb_p99_us", 1250.0),
        ("added_request_p99_ms", 1.4),
        ("throughput_loss", 0.045),
        ("added_memory_mb", 35.0),
        ("onnx_p99_ms", 30.0),
        ("onnx_memory_mb", 180.0),
    ],
)
def test_g2_fails_when_any_metric_exceeds_threshold(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    metric_key: str,
    bad_value: float,
) -> None:
    measured = dict(_PASSING_METRICS)
    measured[metric_key] = bad_value
    _patch_gate2_env(monkeypatch, tmp_path, measured, {})

    res = g2_performance.run_gate(_THRESHOLDS, tier="verify")
    assert res.passed is False
    assert f"perf:{metric_key}" in res.worst_cases


def test_g2_fails_on_regression_over_10_percent_against_baseline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    baseline = {
        "no_input_allow_path_ns": 100.0,
        "classic_check_4kb_p99_us": 20.0,
        "llm_scan_32kb_p99_us": 400.0,
        "added_request_p99_ms": 0.30,
        "throughput_loss": 0.01,
        "added_memory_mb": 10.0,
    }
    # 22.5 us is well under the 50 us max threshold, but regressed +12.5% (> 10%) vs 20.0 us.
    regressed = dict(_PASSING_METRICS)
    regressed["classic_check_4kb_p99_us"] = 22.5
    _patch_gate2_env(monkeypatch, tmp_path, regressed, baseline)

    res = g2_performance.run_gate(_THRESHOLDS, tier="verify")
    assert res.passed is False
    assert "regression:classic_check_4kb_p99_us" in res.worst_cases


def test_bench_run_script_exists_and_declares_required_cli() -> None:
    root = Path(__file__).resolve().parents[2]
    bench_run = root / "bench" / "run.py"
    assert bench_run.exists(), "bench/run.py must exist for Gate 2"

    proc = subprocess.run(
        [sys.executable, str(bench_run), "--help"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "--tier" in proc.stdout
    assert "--report" in proc.stdout
