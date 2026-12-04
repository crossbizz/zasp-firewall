"""Gate 0: Hygiene checks (formatters, linters, core safety, skips, thresholds, baseline)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from evals.gates.common import GateResult, load_json, python_executable, repo_root, run_cmd
from evals.gates.g0_checks import (
    check_thresholds_against_base,
    scan_packages_for_detectors,
    scan_rust_core_safety,
    scan_skipped_tests,
)

RUST_SUMMARY_RE = re.compile(r"test result: \w+\.\s+(\d+) passed;\s+(\d+) failed;\s+(\d+) ignored;")
PYTEST_PASSED_RE = re.compile(r"(\d+) passed")
PYTEST_FAILED_RE = re.compile(r"(\d+) failed")
PYTEST_SKIPPED_RE = re.compile(r"(\d+) skipped")
NODE_PASS_RE = re.compile(r"^# pass (\d+)$", re.MULTILINE)
NODE_FAIL_RE = re.compile(r"^# fail (\d+)$", re.MULTILINE)
NODE_SKIP_RE = re.compile(r"^# skipped (\d+)$", re.MULTILINE)
NODE_TODO_RE = re.compile(r"^# todo (\d+)$", re.MULTILINE)


def _python_lint_targets(root: Path) -> list[str]:
    candidates = ["packages/python", "evals", "tools", "corpus", "spec"]
    return [c for c in candidates if (root / c).exists()]


def _python_test_targets(root: Path) -> list[str]:
    candidates = [
        "packages/python/tests",
        "evals/tests",
        "spec/tests",
        "tools/tests",
        "corpus/tests",
    ]
    return [c for c in candidates if (root / c).exists()]


def _parse_rust_tests(output: str) -> tuple[int, int, int]:
    passed = failed = ignored = 0
    for match in RUST_SUMMARY_RE.finditer(output):
        passed += int(match.group(1))
        failed += int(match.group(2))
        ignored += int(match.group(3))
    return passed, failed, ignored


def _parse_pytest(output: str) -> tuple[int, int, int]:
    last_lines = "\n".join(output.splitlines()[-5:])
    passed = int(m.group(1)) if (m := PYTEST_PASSED_RE.search(last_lines)) else 0
    failed = int(m.group(1)) if (m := PYTEST_FAILED_RE.search(last_lines)) else 0
    skipped = int(m.group(1)) if (m := PYTEST_SKIPPED_RE.search(last_lines)) else 0
    return passed, failed, skipped


def _parse_node_tests(output: str) -> tuple[int, int, int]:
    passed = sum(int(m.group(1)) for m in NODE_PASS_RE.finditer(output))
    failed = sum(int(m.group(1)) for m in NODE_FAIL_RE.finditer(output))
    skipped = sum(int(m.group(1)) for m in NODE_SKIP_RE.finditer(output))
    skipped += sum(int(m.group(1)) for m in NODE_TODO_RE.finditer(output))
    return passed, failed, skipped


def _run_linters(root: Path, py: str) -> tuple[dict[str, bool], list[str], list[str]]:
    statuses: dict[str, bool] = {}
    worst: list[str] = []
    details: list[str] = []

    checks: list[tuple[str, list[str]]] = [
        ("rust_fmt", ["cargo", "fmt", "--all", "--", "--check"]),
        (
            "rust_clippy",
            ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
        ),
        (
            "rust_wasm_check",
            [
                "cargo",
                "check",
                "--target",
                "wasm32-unknown-unknown",
                "-p",
                "zasp-core",
                "-p",
                "zasp-core-wasm",
            ],
        ),
        ("node_typecheck", ["npm", "--prefix", "packages/node", "run", "typecheck"]),
    ]

    py_targets = _python_lint_targets(root)
    if py_targets:
        checks.append(("python_ruff_lint", [py, "-m", "ruff", "check", *py_targets]))
        checks.append(("python_ruff_fmt", [py, "-m", "ruff", "format", "--check", *py_targets]))

    for name, cmd in checks:
        res = run_cmd(cmd, cwd=root)
        ok = res.returncode == 0
        statuses[name] = ok
        if not ok:
            worst.append(f"lint:{name}")
            lines = [ln for ln in res.combined.splitlines() if ln.strip()]
            err_lines = [
                ln
                for ln in lines
                if "error" in ln.lower() or "warning:" in ln.lower() or "-->" in ln
            ]
            snippet = (err_lines or lines)[-6:]
            details.append(f"{name}: {' | '.join(snippet)}")

    return statuses, worst, details


def _failure_tail(output: str, limit: int = 8) -> str:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    return " | ".join(lines[-limit:])


def _run_unit_tests(root: Path, py: str) -> tuple[int, int, int, list[str], list[str]]:
    total_passed = total_failed = total_skipped = 0
    worst: list[str] = []
    details: list[str] = []

    rust = run_cmd(["cargo", "test", "--workspace"], cwd=root)
    rp, rf, ri = _parse_rust_tests(rust.combined)
    total_passed += rp
    total_failed += rf + (0 if rust.returncode == 0 or rf > 0 else 1)
    total_skipped += ri
    if rust.returncode != 0:
        worst.append("tests:rust")
        tail = _failure_tail(rust.combined)
        details.append(f"cargo test --workspace failed: {tail}" if tail else "cargo test failed")

    py_tests = _python_test_targets(root)
    if py_tests:
        pytest_res = run_cmd(
            [py, "-m", "pytest", *py_tests, "-q"],
            cwd=root,
            env={"PYTHONPATH": str(root)},
        )
        pp, pf, ps = _parse_pytest(pytest_res.combined)
        total_passed += pp
        total_failed += pf + (0 if pytest_res.returncode == 0 or pf > 0 else 1)
        total_skipped += ps
        if pytest_res.returncode != 0:
            worst.append("tests:python")
            tail = _failure_tail(pytest_res.combined)
            details.append(f"pytest failed: {tail}" if tail else "pytest failed")

    node = run_cmd(["npm", "--prefix", "packages/node", "test"], cwd=root)
    np, nf, ns = _parse_node_tests(node.combined)
    total_passed += np
    total_failed += nf + (0 if node.returncode == 0 or nf > 0 else 1)
    total_skipped += ns
    if node.returncode != 0:
        worst.append("tests:node")
        tail = _failure_tail(node.combined)
        details.append(f"node tests failed: {tail}" if tail else "node tests failed")

    return total_passed, total_failed, total_skipped, worst, details


def run_gate(
    thresholds: dict[str, Any],
    tier: str = "verify",
    changed_only: bool = False,
) -> GateResult:
    """Execute Gate 0 hygiene checks."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g0_hygiene", {})
    if not gate_cfg.get("enabled", True):
        return GateResult(id="g0_hygiene", enabled=False, passed=True)

    root = repo_root()
    py = python_executable()
    baseline_path = root / "evals" / "baseline.json"
    baseline_total = 0
    if baseline_path.exists():
        baseline = load_json(baseline_path)
        baseline_total = int(baseline.get("test_count", {}).get("total", 0))

    lint_statuses, worst, details = _run_linters(root, py)
    core_violations = scan_rust_core_safety(root / "crates" / "zasp-core" / "src")
    threshold_violations = check_thresholds_against_base(root)
    static_skips = scan_skipped_tests(
        [root / d for d in ("crates", "packages", "evals/tests", "spec", "tools", "corpus", "e2e")]
    )
    pkg_detector_violations = scan_packages_for_detectors(root / "packages")

    passed_tests, failed_tests, runtime_skips, test_worst, test_details = _run_unit_tests(root, py)
    worst.extend(test_worst)
    details.extend(test_details)

    for item in core_violations:
        worst.append(f"core:{item}")
        details.append(f"core safety violation: {item}")
    for item in threshold_violations:
        worst.append(item)
        details.append(item)
    for item in static_skips:
        worst.append(f"skip:{item}")
        details.append(f"skipped test marker: {item}")
    for item in pkg_detector_violations:
        worst.append(f"pkg-detector:{item}")
        details.append(f"detector logic in packages: {item}")

    total_skips = len(static_skips) + runtime_skips
    if runtime_skips > 0:
        worst.append(f"skip:runtime:{runtime_skips}")
        details.append(f"{runtime_skips} test(s) were skipped/ignored at runtime")

    if passed_tests < baseline_total:
        worst.append(f"baseline:tests:{passed_tests}<{baseline_total}")
        details.append(f"test count {passed_tests} is below baseline {baseline_total}")

    all_linters_ok = all(lint_statuses.values())
    passed = (
        all_linters_ok
        and len(core_violations) == 0
        and len(threshold_violations) == 0
        and total_skips == 0
        and len(pkg_detector_violations) == 0
        and failed_tests == 0
        and passed_tests >= baseline_total
    )

    metrics: dict[str, dict[str, Any]] = {
        "linters_passed": {"value": int(all_linters_ok), "min": 1},
        "core_safety_violations": {"value": len(core_violations), "max": 0},
        "threshold_violations": {"value": len(threshold_violations), "max": 0},
        "skipped_tests": {"value": total_skips, "max": 0},
        "package_detector_violations": {"value": len(pkg_detector_violations), "max": 0},
        "tests_failed": {"value": failed_tests, "max": 0},
        "tests_total": {"value": passed_tests, "min": baseline_total},
    }
    return GateResult(
        id="g0_hygiene",
        enabled=True,
        passed=passed,
        metrics=metrics,
        worst_cases=worst[:5],
        details=details[:10],
    )
