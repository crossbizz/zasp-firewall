"""Evaluation loop runner for check, verify, release, and heldout tiers."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.gates import (  # noqa: E402
    g0_hygiene,
    g1_detection,
    g2_performance,
    g3_fail_open,
    g4_privacy,
    g5_parity,
    g6_standalone,
)
from evals.gates.common import GateResult, load_json, python_executable, run_cmd  # noqa: E402

ALL_GATES = [
    g0_hygiene,
    g1_detection,
    g2_performance,
    g3_fail_open,
    g4_privacy,
    g5_parity,
    g6_standalone,
]


def build_report(tier: str, results: list[GateResult]) -> dict[str, Any]:
    """Assemble the machine-readable eval report written to evals/reports/latest.json."""
    overall_passed = all(r.passed for r in results if r.enabled)
    return {
        "tier": tier,
        "passed": overall_passed,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gates": [r.to_dict() for r in results],
    }


def write_report(report: dict[str, Any], path: Path) -> None:
    """Write formatted JSON report, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _run_heldout(corpus_dir: str | None, report_path: str | None) -> int:
    if not corpus_dir or not report_path:
        print("--tier heldout requires --corpus-dir and --report", file=sys.stderr)
        return 2
    corpus_runner = ROOT / "corpus" / "runner.py"
    if not corpus_runner.exists():
        print("corpus/runner.py does not exist yet", file=sys.stderr)
        return 1
    res = run_cmd(
        [
            python_executable(),
            str(corpus_runner),
            "--tier",
            "heldout",
            "--corpus-dir",
            corpus_dir,
            "--report",
            report_path,
        ],
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT)},
    )
    if res.stdout:
        print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    return res.returncode


def _print_summary(report: dict[str, Any], report_path: Path) -> None:
    status = "PASS" if report["passed"] else "FAIL"
    print(f"[evals] tier={report['tier']} result={status} report={report_path}")
    for gate in report["gates"]:
        state = "disabled" if not gate["enabled"] else ("PASS" if gate["passed"] else "FAIL")
        worst = f" worst={gate['worst_cases']}" if gate["worst_cases"] else ""
        print(f"  - {gate['id']}: {state}{worst}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run zasp-firewall evaluation gates")
    parser.add_argument(
        "--tier",
        choices=["check", "verify", "release", "heldout"],
        default="verify",
    )
    parser.add_argument("--changed-only", action="store_true")
    parser.add_argument("--corpus-dir", default=None)
    parser.add_argument("--report", default=None)
    args = parser.parse_args(argv)

    if args.tier == "heldout":
        return _run_heldout(args.corpus_dir, args.report)

    thresholds = load_json(ROOT / "evals" / "thresholds.json")
    gates_to_run = [g0_hygiene] if args.tier == "check" else ALL_GATES
    results = [
        gate.run_gate(thresholds, tier=args.tier, changed_only=args.changed_only)
        for gate in gates_to_run
    ]

    report_path = Path(args.report) if args.report else (ROOT / "evals" / "reports" / "latest.json")
    report = build_report(args.tier, results)
    write_report(report, report_path)
    _print_summary(report, report_path)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
