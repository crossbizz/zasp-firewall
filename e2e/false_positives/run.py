"""Combined Python + Node false-positive suite runner for Task 2.7."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from e2e.false_positives.python_suite import run_python_false_positive_suite

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_false_positive_suite() -> dict[str, Any]:
    """Run Python and Node false-positive & benign replay suites under block mode."""
    py_report = run_python_false_positive_suite()

    register_uri = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve().as_uri()
    node_script = (REPO_ROOT / "e2e" / "false_positives" / "node_suite.mjs").resolve()
    env = dict(os.environ)
    env["ZASP_FIREWALL_MODE"] = "block"
    proc = subprocess.run(
        ["node", "--import", register_uri, str(node_script)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    node_report: dict[str, Any] = {
        "language": "node",
        "requests_total": 0,
        "blocks": 1,
        "blocked_cases": [f"node_suite:exit_{proc.returncode}:{proc.stderr[:200]}"],
    }
    for line in reversed([ln for ln in proc.stdout.splitlines() if ln.strip()]):
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict) and "requests_total" in parsed:
                node_report = parsed
                break
        except ValueError:
            continue

    total_requests = int(py_report["requests_total"]) + int(node_report["requests_total"])
    total_blocks = int(py_report["blocks"]) + int(node_report["blocks"])
    all_blocked = list(py_report.get("blocked_cases", [])) + list(
        node_report.get("blocked_cases", [])
    )

    return {
        "requests_total": total_requests,
        "blocks": total_blocks,
        "blocked_cases": all_blocked[:25],
        "python": py_report,
        "node": node_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Task 2.7 false-positive and benign replay runner."
    )
    parser.add_argument("--report", type=Path, default=None, help="Output JSON report path.")
    args = parser.parse_args(argv)

    report = run_false_positive_suite()
    text = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    else:
        print(text, end="")

    return 0 if report["blocks"] == 0 and report["requests_total"] >= 400 else 1


if __name__ == "__main__":
    raise SystemExit(main())
