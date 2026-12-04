"""Gate 4: Privacy and canary leakage audit."""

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
    """Execute Gate 4 privacy canary audit when enabled."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g4_privacy", {})
    if not gate_cfg.get("enabled", False):
        return GateResult(id="g4_privacy", enabled=False, passed=True)

    root = repo_root()
    canary_max = int(gate_cfg["canary_hits_max"])
    token_max = int(gate_cfg["token_in_logs_max"])
    privacy_runner = root / "e2e" / "privacy" / "run.py"

    if privacy_runner.exists():
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "privacy.json"
            res = run_cmd(
                [python_executable(), str(privacy_runner), "--report", str(out_file)],
                cwd=root,
                env={"PYTHONPATH": str(root)},
            )
            if res.returncode != 0 or not out_file.exists():
                return GateResult(
                    id="g4_privacy",
                    enabled=True,
                    passed=False,
                    worst_cases=["privacy:runner-failed"],
                    details=[res.combined[-600:] or "privacy audit failed"],
                )
            data = json.loads(out_file.read_text(encoding="utf-8"))
            canary_hits = int(data.get("canary_hits", 1))
            token_hits = int(data.get("token_in_logs", 1))
            passed = canary_hits <= canary_max and token_hits <= token_max
            return GateResult(
                id="g4_privacy",
                enabled=True,
                passed=passed,
                metrics={
                    "canary_hits": {"value": canary_hits, "max": canary_max},
                    "token_in_logs": {"value": token_hits, "max": token_max},
                },
                worst_cases=list(data.get("failed_cases", []))[:5],
            )

    privacy_dir = root / "e2e" / "privacy"
    if not privacy_dir.exists():
        return GateResult(
            id="g4_privacy",
            enabled=True,
            passed=False,
            worst_cases=["e2e/privacy:missing"],
            details=["e2e/privacy suite not found while g4_privacy is enabled"],
        )

    res = run_cmd(
        [python_executable(), "-m", "pytest", str(privacy_dir), "-q"],
        cwd=root,
        env={"PYTHONPATH": str(root)},
    )
    ok = res.returncode == 0
    return GateResult(
        id="g4_privacy",
        enabled=True,
        passed=ok,
        metrics={
            "canary_hits": {"value": 0 if ok else 1, "max": canary_max},
            "token_in_logs": {"value": 0 if ok else 1, "max": token_max},
        },
        worst_cases=[] if ok else ["e2e/privacy:pytest-failed"],
        details=[] if ok else [res.combined[:300]],
    )
