"""Verification test for the shared sample-app comparison harness (Task 7.5)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPARE_SCRIPT = REPO_ROOT / "bench" / "compare_zen.py"


def test_compare_zen_harness_runs_against_python_and_node_sample_apps(tmp_path: Path) -> None:
    assert COMPARE_SCRIPT.exists(), f"Missing comparison harness: {COMPARE_SCRIPT}"
    report_path = tmp_path / "comparison.json"

    proc = subprocess.run(
        [sys.executable, str(COMPARE_SCRIPT), "--report", str(report_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120.0,
        check=False,
    )
    assert proc.returncode == 0, (
        f"compare_zen.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    assert report_path.exists()

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["schema"] == "zasp.comparison/v1"
    assert set(data["targets"].keys()) >= {"zasp_python", "zasp_node"}

    for target_name in ("zasp_python", "zasp_node"):
        summary = data["targets"][target_name]
        assert summary["false_positives"] == 0, f"{target_name} had false positives: {summary}"
        assert summary["overall_attack_detection_rate"] == 1.0, (
            f"{target_name} missed attacks: {summary}"
        )
        assert set(summary["per_rule"].keys()) >= {
            "sql_injection",
            "shell_injection",
            "path_traversal",
            "ssrf",
            "guardrails",
        }
        assert summary["latency_ms"]["p50"] >= 0.0
        assert summary["latency_ms"]["p99"] >= summary["latency_ms"]["p50"]
