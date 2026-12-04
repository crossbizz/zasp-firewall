"""Tests for the shared corpus format, seed vectors, and runner modes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from corpus.loader import load_corpus_dir, validate_case
from corpus.runner import evaluate_cases, evaluate_parity, format_heldout_report

REPO_ROOT = Path(__file__).resolve().parents[2]
CLASSIC_RULES = (
    "sql_injection",
    "shell_injection",
    "path_traversal",
    "ssrf",
    "nosql_injection",
    "prototype_pollution",
    "tenant_idor",
)
IMPLEMENTED_RULES = {
    "sql_injection",
    "shell_injection",
    "path_traversal",
    "ssrf",
    "nosql_injection",
    "prototype_pollution",
    "tenant_idor",
    "guardrails",
    "mcp",
}
GUARDRAIL_RULE_IDS = {
    "injection.instruction_override",
    "injection.role_switch",
    "injection.prompt_extraction",
    "injection.jailbreak",
    "pii.us_ssn",
    "pii.credit_card",
    "pii.email",
    "pii.phone",
    "secret.private_key",
    "secret.aws_access_key",
    "secret.generic_api_key",
}


def test_seed_corpus_has_50_valid_cases_per_classic_rule() -> None:
    cases = load_corpus_dir(REPO_ROOT / "corpus" / "classic")
    seen_ids: set[str] = set()
    by_rule: dict[str, list[dict]] = {r: [] for r in CLASSIC_RULES}

    for case in cases:
        errors = validate_case(case)
        assert errors == [], f"Invalid case {case.get('id')}: {errors}"
        cid = case["id"]
        assert cid not in seen_ids, f"Duplicate corpus case id: {cid}"
        seen_ids.add(cid)
        assert case["source"].strip(), f"Missing source on case {cid}"
        if case["rule"] in by_rule:
            by_rule[case["rule"]].append(case)

    for rule in CLASSIC_RULES:
        rule_cases = by_rule[rule]
        assert len(rule_cases) >= 50, f"{rule} has only {len(rule_cases)} cases (< 50)"
        attacks = [c for c in rule_cases if c["expected"] == "block"]
        benign = [c for c in rule_cases if c["expected"] == "allow"]
        assert len(attacks) >= 30, f"{rule} should have substantial attack vectors"
        assert len(benign) >= 10, f"{rule} should have realistic benign vectors"


def test_python_core_detection_rates_on_classic_corpus() -> None:
    cases = load_corpus_dir(REPO_ROOT / "corpus" / "classic")
    summary = evaluate_cases(cases)
    for rule in CLASSIC_RULES:
        stats = summary[rule]
        assert stats["attacks_total"] >= 30
        assert stats["benign_total"] >= 10
        assert stats["benign_blocked"] == 0, f"False positives on {rule}: {stats['failed_cases']}"
        if rule in IMPLEMENTED_RULES:
            rate = stats["attacks_blocked"] / stats["attacks_total"]
            assert rate >= 0.99, f"{rule} block rate {rate:.2%} < 99%: {stats['failed_cases']}"
        else:
            assert stats["attacks_blocked"] == 0


def test_cross_language_parity_rust_python_node_on_implemented_rules() -> None:
    cases = load_corpus_dir(REPO_ROOT / "corpus", rules_filter=IMPLEMENTED_RULES)
    result = evaluate_parity(cases)
    assert result["engines"] == ["rust", "python", "node"]
    assert result["cases_checked"] >= 50 * len(CLASSIC_RULES) + 90
    assert result["mismatches"] == 0, f"Parity mismatches: {result['mismatched_cases']}"


def test_guardrails_corpus_covers_all_11_rules_and_meets_precision_recall() -> None:
    cases = load_corpus_dir(REPO_ROOT / "corpus" / "guardrails")
    seen_ids: set[str] = set()
    covered_rules: set[str] = set()
    for case in cases:
        errors = validate_case(case)
        assert errors == [], f"Invalid guardrail case {case.get('id')}: {errors}"
        cid = case["id"]
        assert cid not in seen_ids, f"Duplicate guardrail case id: {cid}"
        seen_ids.add(cid)
        assert case["source"].strip(), f"Missing source on case {cid}"
        if case.get("expected_rule"):
            covered_rules.add(str(case["expected_rule"]))

    assert covered_rules == GUARDRAIL_RULE_IDS, (
        f"Missing guardrail rules: {GUARDRAIL_RULE_IDS - covered_rules}"
    )

    summary = evaluate_cases(cases, rules_filter={"guardrails"})
    stats = summary["guardrails"]
    tp = stats["attacks_blocked"]
    fp = stats["benign_blocked"]
    fn = max(0, stats["attacks_total"] - stats["attacks_blocked"])
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    assert precision >= 0.99, (
        f"Guardrails precision {precision:.4f} < 0.99: {stats['failed_cases']}"
    )
    assert recall >= 0.95, f"Guardrails recall {recall:.4f} < 0.95: {stats['failed_cases']}"


def test_mcp_corpus_valid_and_meets_100_percent_accuracy() -> None:
    cases = load_corpus_dir(REPO_ROOT / "corpus" / "mcp")
    assert len(cases) >= 40, f"Expected >= 40 MCP cases, got {len(cases)}"
    seen_ids: set[str] = set()
    for case in cases:
        errors = validate_case(case)
        assert errors == [], f"Invalid MCP case {case.get('id')}: {errors}"
        cid = case["id"]
        assert cid not in seen_ids, f"Duplicate MCP case id: {cid}"
        seen_ids.add(cid)
        assert case["source"].strip(), f"Missing source on case {cid}"

    summary = evaluate_cases(cases, rules_filter={"mcp"})
    assert "mcp" in summary, f"Expected 'mcp' aggregate bucket in summary, got {list(summary)}"
    stats = summary["mcp"]
    total = stats["attacks_total"] + stats["benign_total"]
    correct = stats["attacks_blocked"] + (stats["benign_total"] - stats["benign_blocked"])
    acc = (correct / total) if total > 0 else 0.0
    assert acc == 1.0, f"MCP accuracy {acc:.4f} < 1.0 ({correct}/{total}): {stats['failed_cases']}"


def test_heldout_mode_produces_totals_only_report_and_supports_all_json_layouts(
    tmp_path: Path,
) -> None:
    secret_id = "heldout-secret-case-id-999"
    secret_payload = "SELECT * FROM secret_table WHERE x = '' OR 1=1 --'"
    secret_source = "private-heldout-source-do-not-leak"

    # Layout 1: JSONL file
    (tmp_path / "a.jsonl").write_text(
        json.dumps(
            {
                "id": secret_id,
                "rule": "sql_injection",
                "sink": "sql",
                "dialect": "postgres",
                "inputs": ["' OR 1=1 --"],
                "payload": secret_payload,
                "expected": "block",
                "source": secret_source,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Layout 2: single JSON object file
    (tmp_path / "b.json").write_text(
        json.dumps(
            {
                "id": "heldout-benign-1",
                "rule": "sql_injection",
                "sink": "sql",
                "dialect": "postgres",
                "inputs": ["O'Brien"],
                "payload": "SELECT * FROM users WHERE name = $1",
                "expected": "allow",
                "source": "private-benign-source",
            }
        ),
        encoding="utf-8",
    )
    # Layout 3: JSON array file
    (tmp_path / "c.json").write_text(
        json.dumps(
            [
                {
                    "id": "heldout-ssrf-1",
                    "rule": "ssrf",
                    "sink": "ssrf",
                    "inputs": ["http://169.254.169.254/latest/meta-data/"],
                    "payload": "http://169.254.169.254/latest/meta-data/",
                    "resolved_ip": "169.254.169.254",
                    "expected": "block",
                    "source": "private-ssrf-source",
                }
            ]
        ),
        encoding="utf-8",
    )

    report_path = tmp_path / "heldout_report.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "evals" / "runner.py"),
            "--tier",
            "heldout",
            "--corpus-dir",
            str(tmp_path),
            "--report",
            str(report_path),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    raw_report = report_path.read_text(encoding="utf-8")

    # Verify zero leakage of case identifiers, payloads, or sources
    for forbidden in (
        secret_id,
        secret_payload,
        secret_source,
        "heldout-benign-1",
        "heldout-ssrf-1",
    ):
        assert forbidden not in raw_report
        assert forbidden not in proc.stdout

    parsed = json.loads(raw_report)
    assert set(parsed.keys()) == {"tier", "rules"}
    assert parsed["tier"] == "heldout"
    assert parsed["rules"] == {
        "sql_injection": {
            "attacks_total": 1,
            "attacks_blocked": 1,
            "benign_total": 1,
            "benign_blocked": 0,
        },
        "ssrf": {
            "attacks_total": 1,
            "attacks_blocked": 1,
            "benign_total": 0,
            "benign_blocked": 0,
        },
    }

    # Direct helper check
    totals = format_heldout_report(
        {
            "sql_injection": {
                "attacks_total": 2,
                "attacks_blocked": 1,
                "benign_total": 3,
                "benign_blocked": 0,
                "failed_cases": ["leak"],
            }
        }
    )
    assert "failed_cases" not in totals["rules"]["sql_injection"]
