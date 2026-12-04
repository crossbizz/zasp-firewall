"""Gate 5: Cross-language parity (Rust, Python, Node return identical verdicts)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from evals.gates.common import GateResult, python_executable, repo_root, run_cmd


def run_gate(
    thresholds: dict[str, Any],
    tier: str = "verify",
    changed_only: bool = False,
) -> GateResult:
    """Execute Gate 5 cross-language parity checks when enabled."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g5_parity", {})
    if not gate_cfg.get("enabled", False):
        return GateResult(id="g5_parity", enabled=False, passed=True)

    root = repo_root()
    mismatches_max = int(gate_cfg["mismatches_max"])
    corpus_runner = root / "corpus" / "runner.py"
    if not corpus_runner.exists():
        return GateResult(
            id="g5_parity",
            enabled=True,
            passed=False,
            worst_cases=["corpus/runner.py:missing"],
            details=["corpus/runner.py not found while g5_parity is enabled"],
        )

    enabled_rules = [
        name
        for name, cfg in thresholds.get("g1_detection", {}).get("rules", {}).items()
        if isinstance(cfg, dict) and cfg.get("enabled")
    ]
    with tempfile.TemporaryDirectory() as tmpdir:
        out_file = Path(tmpdir) / "parity.json"
        cmd = [
            python_executable(),
            str(corpus_runner),
            "--tier",
            "parity",
            "--report",
            str(out_file),
        ]
        if enabled_rules:
            cmd.extend(["--rules", ",".join(enabled_rules)])
        res = run_cmd(cmd, cwd=root, env={"PYTHONPATH": str(root)})
        if res.returncode != 0 or not out_file.exists():
            return GateResult(
                id="g5_parity",
                enabled=True,
                passed=False,
                worst_cases=["parity:runner-failed"],
                details=[res.combined[:300] or "parity runner failed"],
            )
        data = json.loads(out_file.read_text(encoding="utf-8"))

    mismatches = int(data.get("mismatches", 0))
    worst = list(data.get("mismatched_cases", []))[:5]
    return GateResult(
        id="g5_parity",
        enabled=True,
        passed=mismatches <= mismatches_max,
        metrics={"mismatches": {"value": mismatches, "max": mismatches_max}},
        worst_cases=worst,
    )
