"""CLI entrypoint for `zasp-firewall` (`doctor` and `run -- <cmd>`)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from zasp_firewall.doctor import run_doctor


def _run_with_protection(cmd: Sequence[str]) -> int:
    if not cmd:
        sys.stderr.write("Usage: zasp-firewall run -- <command> [args...]\n")
        return 2
    bootstrap_dir = str(Path(__file__).resolve().parent / "bootstrap")
    env = dict(os.environ)
    existing_pypath = env.get("PYTHONPATH", "")
    parts = [p for p in existing_pypath.split(os.pathsep) if p and p != bootstrap_dir]
    env["PYTHONPATH"] = os.pathsep.join([bootstrap_dir, *parts])
    env["ZASP_FIREWALL_AUTO_PROTECT"] = "1"
    try:
        completed = subprocess.run(list(cmd), env=env, check=False)
        return int(completed.returncode)
    except FileNotFoundError:
        sys.stderr.write(f"zasp-firewall: command not found: {cmd[0]}\n")
        return 127


def _cmd_doctor(args: argparse.Namespace) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    cwd = Path(args.cwd).resolve() if args.cwd else Path.cwd()
    report = run_doctor(cwd=cwd, policy_path=args.policy)
    sys.stdout.write(report.format_output())
    sys.stdout.flush()
    return 0 if report.ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)

    # Support `zasp-firewall run -- <cmd> [args...]` and `zasp-firewall run <cmd> [args...]`
    if raw and raw[0] == "run":
        rest = raw[1:]
        if rest and rest[0] == "--":
            rest = rest[1:]
        return _run_with_protection(rest)

    parser = argparse.ArgumentParser(
        prog="zasp-firewall",
        description="zasp-firewall CLI (doctor, run)",
    )
    sub = parser.add_subparsers(dest="command")

    doc_parser = sub.add_parser(
        "doctor",
        help="Verify hooks, policy file, and optional Zasp connectivity",
    )
    doc_parser.add_argument("--policy", default=None, help="Path to zasp-firewall.toml")
    doc_parser.add_argument("--cwd", default=None, help="Working directory to inspect")

    sub.add_parser("run", help="Run a command with zasp-firewall protection preloaded")

    parsed = parser.parse_args(raw)
    if parsed.command == "doctor":
        return _cmd_doctor(parsed)

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
