"""Unit tests for evals/runner.py orchestration and report format."""

from __future__ import annotations

import json
from pathlib import Path

from evals.gates.common import GateResult
from evals.runner import build_report, write_report


def test_build_report_caps_worst_cases_and_computes_overall_pass() -> None:
    g0 = GateResult(
        id="g0_hygiene",
        enabled=True,
        passed=True,
        metrics={"tests_total": {"value": 10, "min": 10}},
        worst_cases=[],
    )
    g1 = GateResult(
        id="g1_detection",
        enabled=True,
        passed=False,
        metrics={"sql_injection.block_rate": {"value": 0.5, "min": 0.99}},
        worst_cases=["c1", "c2", "c3", "c4", "c5", "c6", "c7"],
    )
    g2 = GateResult(id="g2_performance", enabled=False, passed=True, metrics={}, worst_cases=[])

    report = build_report("verify", [g0, g1, g2])
    assert report["tier"] == "verify"
    assert report["passed"] is False
    assert len(report["gates"]) == 3
    assert report["gates"][1]["worst_cases"] == ["c1", "c2", "c3", "c4", "c5"]


def test_write_report_creates_parent_directories(tmp_path: Path) -> None:
    report_path = tmp_path / "nested" / "latest.json"
    report = build_report(
        "check",
        [GateResult(id="g0_hygiene", enabled=True, passed=True, metrics={}, worst_cases=[])],
    )
    write_report(report, report_path)
    loaded = json.loads(report_path.read_text(encoding="utf-8"))
    assert loaded["passed"] is True
    assert loaded["tier"] == "check"
