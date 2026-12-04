"""Gate 6: Standalone operation (no token/network) and optional Zasp reporting."""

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
    """Execute Gate 6 standalone and schema-valid reporting checks when enabled."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g6_standalone", {})
    if not gate_cfg.get("enabled", False):
        return GateResult(id="g6_standalone", enabled=False, passed=True)

    root = repo_root()
    outbound_max = int(gate_cfg["outbound_connections_without_token_max"])
    schema_max = int(gate_cfg["schema_violations_max"])
    runner = root / "e2e" / "standalone" / "run.py"

    if runner.exists():
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "standalone.json"
            res = run_cmd(
                [python_executable(), str(runner), "--report", str(out_file)],
                cwd=root,
                env={"PYTHONPATH": str(root)},
            )
            if res.returncode != 0 or not out_file.exists():
                return GateResult(
                    id="g6_standalone",
                    enabled=True,
                    passed=False,
                    worst_cases=["standalone:runner-failed"],
                    details=[res.combined[-600:] or "standalone suite failed"],
                )
            data = json.loads(out_file.read_text(encoding="utf-8"))
            outbound = int(data.get("outbound_connections_without_token", 1))
            schema_violations = int(data.get("schema_violations", 1))
            passed = outbound <= outbound_max and schema_violations <= schema_max
            return GateResult(
                id="g6_standalone",
                enabled=True,
                passed=passed,
                metrics={
                    "outbound_connections_without_token": {"value": outbound, "max": outbound_max},
                    "schema_violations": {"value": schema_violations, "max": schema_max},
                },
                worst_cases=list(data.get("failed_cases", []))[:5],
            )

    standalone_dir = root / "e2e" / "standalone"
    if not standalone_dir.exists():
        return GateResult(
            id="g6_standalone",
            enabled=True,
            passed=False,
            worst_cases=["e2e/standalone:missing"],
            details=["e2e/standalone suite not found while g6_standalone is enabled"],
        )

    res = run_cmd(
        [python_executable(), "-m", "pytest", str(standalone_dir), "-q"],
        cwd=root,
        env={"PYTHONPATH": str(root)},
    )
    ok = res.returncode == 0
    return GateResult(
        id="g6_standalone",
        enabled=True,
        passed=ok,
        metrics={
            "outbound_connections_without_token": {"value": 0 if ok else 1, "max": outbound_max},
            "schema_violations": {"value": 0 if ok else 1, "max": schema_max},
        },
        worst_cases=[] if ok else ["e2e/standalone:pytest-failed"],
        details=[] if ok else [res.combined[:300]],
    )
