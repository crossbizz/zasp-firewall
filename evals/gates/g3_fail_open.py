"""Gate 3: Fail-open verification under injected faults."""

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
    """Execute Gate 3 fail-open chaos suite when enabled."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g3_fail_open", {})
    if not gate_cfg.get("enabled", False):
        return GateResult(id="g3_fail_open", enabled=False, passed=True)

    root = repo_root()
    max_errors = int(gate_cfg["app_visible_errors_max"])
    chaos_runner = root / "e2e" / "chaos" / "run.py"

    if chaos_runner.exists():
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "chaos.json"
            res = run_cmd(
                [python_executable(), str(chaos_runner), "--report", str(out_file)],
                cwd=root,
                env={"PYTHONPATH": str(root)},
            )
            if res.returncode != 0 or not out_file.exists():
                return GateResult(
                    id="g3_fail_open",
                    enabled=True,
                    passed=False,
                    worst_cases=["chaos:runner-failed"],
                    details=[res.combined[-600:] or "chaos suite failed"],
                )
            data = json.loads(out_file.read_text(encoding="utf-8"))
            errors = int(data.get("app_visible_errors", 1))
            worst = list(data.get("failed_scenarios", []))[:5]
            return GateResult(
                id="g3_fail_open",
                enabled=True,
                passed=errors <= max_errors,
                metrics={"app_visible_errors": {"value": errors, "max": max_errors}},
                worst_cases=worst,
            )

    chaos_dir = root / "e2e" / "chaos"
    if not chaos_dir.exists():
        return GateResult(
            id="g3_fail_open",
            enabled=True,
            passed=False,
            worst_cases=["e2e/chaos:missing"],
            details=["e2e/chaos suite not found while g3_fail_open is enabled"],
        )

    res = run_cmd(
        [python_executable(), "-m", "pytest", str(chaos_dir), "-q"],
        cwd=root,
        env={"PYTHONPATH": str(root)},
    )
    ok = res.returncode == 0
    return GateResult(
        id="g3_fail_open",
        enabled=True,
        passed=ok,
        metrics={"app_visible_errors": {"value": 0 if ok else 1, "max": max_errors}},
        worst_cases=[] if ok else ["e2e/chaos:pytest-failed"],
        details=[] if ok else [res.combined[:300]],
    )
