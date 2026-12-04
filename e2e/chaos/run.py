"""Gate 3 chaos runner executing Python and Node fail-open scenarios."""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from tools.mock_zasp.server import MockZaspServer

REPO_ROOT = Path(__file__).resolve().parents[2]
CHAOS_TOKEN = "zasp_chaos_gate3_token_001"


def _find_closed_localhost_url() -> str:
    """Bind and immediately release an ephemeral localhost port so connections get refused."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


def _run_probe(
    name: str,
    cmd: list[str],
    env: dict[str, str],
) -> list[dict[str, Any]]:
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:400]
        return [
            {
                "id": f"{name}:process_failed",
                "language": name,
                "passed": False,
                "app_visible_errors": 1,
                "details": f"exit={proc.returncode} {detail}",
            }
        ]
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    for line in reversed(lines):
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict) and isinstance(parsed.get("scenarios"), list):
                return list(parsed["scenarios"])
        except ValueError:
            continue
    return [
        {
            "id": f"{name}:invalid_output",
            "language": name,
            "passed": False,
            "app_visible_errors": 1,
            "details": f"Could not parse JSON output: {proc.stdout[:300]}",
        }
    ]


def run_chaos_suite() -> dict[str, Any]:
    """Run all Gate 3 fail-open scenarios across Python and Node and summarize results."""
    closed_url = _find_closed_localhost_url()
    all_scenarios: list[dict[str, Any]] = []

    with MockZaspServer(valid_tokens={CHAOS_TOKEN}) as mock_zasp:
        base_env = dict(os.environ)
        base_env.update(
            {
                "PYTHONPATH": str(REPO_ROOT),
                "CHAOS_MOCK_URL": mock_zasp.url,
                "CHAOS_CLOSED_URL": closed_url,
                "CHAOS_TOKEN": CHAOS_TOKEN,
            }
        )

        py_cmd = [sys.executable, str(REPO_ROOT / "e2e" / "chaos" / "python_scenarios.py")]
        all_scenarios.extend(_run_probe("python", py_cmd, base_env))

        register_uri = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve().as_uri()
        node_cmd = [
            "node",
            "--import",
            register_uri,
            str(REPO_ROOT / "e2e" / "chaos" / "node_probe.mjs"),
        ]
        all_scenarios.extend(_run_probe("node", node_cmd, base_env))

    app_visible_errors = sum(int(s.get("app_visible_errors", 0)) for s in all_scenarios)
    failed_scenarios = [str(s["id"]) for s in all_scenarios if not s.get("passed", False)]
    return {
        "app_visible_errors": app_visible_errors,
        "failed_scenarios": failed_scenarios,
        "scenarios_total": len(all_scenarios),
        "scenarios_passed": len(all_scenarios) - len(failed_scenarios),
        "scenarios": all_scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 3 fail-open chaos suite runner.")
    parser.add_argument("--report", type=Path, default=None, help="Output JSON report path.")
    args = parser.parse_args(argv)

    report = run_chaos_suite()
    text = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    else:
        print(text, end="")

    passed = report["app_visible_errors"] == 0 and len(report["failed_scenarios"]) == 0
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
