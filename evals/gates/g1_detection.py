"""Gate 1: Detection accuracy, false positives, and sink coverage."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from evals.gates.common import GateResult, python_executable, repo_root, run_cmd

CLASSIC_RULES = {
    "sql_injection",
    "shell_injection",
    "path_traversal",
    "ssrf",
    "nosql_injection",
    "prototype_pollution",
    "tenant_idor",
}


def _enabled_rules(gate_cfg: dict[str, Any]) -> list[str]:
    rules = gate_cfg.get("rules", {})
    return [name for name, cfg in rules.items() if isinstance(cfg, dict) and cfg.get("enabled")]


def _check_sink_coverage(
    root: Path,
    min_cov: float,
    metrics: dict[str, dict[str, Any]],
    worst: list[str],
    details: list[str],
) -> bool:
    manifest = root / "e2e" / "sinks.json"
    if not manifest.exists():
        return True
    data = json.loads(manifest.read_text(encoding="utf-8"))
    sinks = data.get("sinks", [])
    if not sinks:
        return True
    uncovered = [s["id"] for s in sinks if not (s.get("attack_test") and s.get("benign_test"))]
    coverage = (len(sinks) - len(uncovered)) / len(sinks)
    metrics["sink_coverage"] = {"value": round(coverage, 4), "min": min_cov}
    if coverage < min_cov:
        worst.extend(f"sink:{sid}" for sid in uncovered[:5])
        details.append(f"sink coverage {coverage:.2%} < {min_cov:.2%}")
        return False
    return True


def run_gate(
    thresholds: dict[str, Any],
    tier: str = "verify",
    changed_only: bool = False,
) -> GateResult:
    """Execute Gate 1 detection checks for all enabled rules."""
    _ = (tier, changed_only)
    gate_cfg = thresholds.get("g1_detection", {})
    enabled_rules = _enabled_rules(gate_cfg)
    if not enabled_rules:
        return GateResult(id="g1_detection", enabled=False, passed=True)

    root = repo_root()
    corpus_runner = root / "corpus" / "runner.py"
    if not corpus_runner.exists():
        return GateResult(
            id="g1_detection",
            enabled=True,
            passed=False,
            worst_cases=["corpus/runner.py:missing"],
            details=["corpus/runner.py not found"],
        )

    metrics: dict[str, dict[str, Any]] = {}
    worst: list[str] = []
    details: list[str] = []
    passed = True

    with tempfile.TemporaryDirectory() as tmpdir:
        report_file = Path(tmpdir) / "corpus_report.json"
        cmd = [
            python_executable(),
            str(corpus_runner),
            "--tier",
            "dev",
            "--rules",
            ",".join(enabled_rules),
            "--report",
            str(report_file),
        ]
        res = run_cmd(cmd, cwd=root, env={"PYTHONPATH": str(root)})
        if res.returncode != 0 or not report_file.exists():
            return GateResult(
                id="g1_detection",
                enabled=True,
                passed=False,
                worst_cases=["corpus:runner-failed"],
                details=[res.combined[:300] or "corpus runner failed"],
            )
        corpus_report = json.loads(report_file.read_text(encoding="utf-8"))

    rules_data = corpus_report.get("rules", {})
    block_rate_min = float(gate_cfg["attack_block_rate_min"])
    fp_max = int(gate_cfg["false_positive_blocks_max"])

    for rule in enabled_rules:
        stats = rules_data.get(rule)
        if not isinstance(stats, dict):
            passed = False
            worst.append(f"rule:{rule}:missing")
            details.append(f"No corpus results for enabled rule {rule}")
            continue

        attacks_total = int(stats.get("attacks_total", 0))
        attacks_blocked = int(stats.get("attacks_blocked", 0))
        benign_blocked = int(stats.get("benign_blocked", 0))

        if rule in CLASSIC_RULES:
            rate = (attacks_blocked / attacks_total) if attacks_total > 0 else 0.0
            metrics[f"{rule}.block_rate"] = {"value": round(rate, 4), "min": block_rate_min}
            metrics[f"{rule}.false_positives"] = {"value": benign_blocked, "max": fp_max}
            if rate < block_rate_min or attacks_total == 0:
                passed = False
                details.append(f"{rule} block_rate {rate:.4f} < {block_rate_min}")
            if benign_blocked > fp_max:
                passed = False
                details.append(f"{rule} false positives {benign_blocked} > {fp_max}")
        elif rule == "guardrails":
            prec_min = float(gate_cfg["guardrail_precision_min"])
            rec_min = float(gate_cfg["guardrail_recall_min"])
            tp = attacks_blocked
            fp = benign_blocked
            fn = max(0, attacks_total - attacks_blocked)
            precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
            recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
            metrics["guardrails.precision"] = {"value": round(precision, 4), "min": prec_min}
            metrics["guardrails.recall"] = {"value": round(recall, 4), "min": rec_min}
            if precision < prec_min or recall < rec_min:
                passed = False
        elif rule == "mcp":
            acc_min = float(gate_cfg["mcp_accuracy_min"])
            total = attacks_total + int(stats.get("benign_total", 0))
            correct = attacks_blocked + (int(stats.get("benign_total", 0)) - benign_blocked)
            acc = (correct / total) if total > 0 else 0.0
            metrics["mcp.accuracy"] = {"value": round(acc, 4), "min": acc_min}
            if acc < acc_min or total == 0:
                passed = False

        worst.extend(stats.get("failed_cases", [])[:5])

    sink_cov_min = float(gate_cfg.get("sink_coverage_min", 1.0))
    if not _check_sink_coverage(root, sink_cov_min, metrics, worst, details):
        passed = False

    return GateResult(
        id="g1_detection",
        enabled=True,
        passed=passed,
        metrics=metrics,
        worst_cases=worst[:5],
        details=details[:10],
    )
