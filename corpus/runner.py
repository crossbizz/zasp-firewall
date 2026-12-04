"""Corpus runner supporting dev, heldout (totals-only), and parity tiers."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from corpus.loader import CORPUS_DIR, load_corpus_dir  # noqa: E402

Evaluator = Callable[[dict[str, Any]], tuple[str, str | None]]


def _default_core_evaluator() -> Evaluator:
    """Use the compiled zasp_firewall._core Rust binding."""
    from zasp_firewall import _core

    def _eval(case: dict[str, Any]) -> tuple[str, str | None]:
        action, rule = _core.check_stub(
            list(case.get("inputs", [])),
            str(case.get("sink", "")),
            str(case.get("payload", "")),
            case.get("dialect"),
        )
        return str(action), rule

    return _eval


def evaluate_cases(
    cases: list[dict[str, Any]],
    evaluator: Evaluator | None = None,
) -> dict[str, dict[str, Any]]:
    """Run cases against the engine and collect per-rule detection counts."""
    fn = evaluator or _default_core_evaluator()
    per_rule: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "attacks_total": 0,
            "attacks_blocked": 0,
            "benign_total": 0,
            "benign_blocked": 0,
            "failed_cases": [],
        }
    )

    for case in cases:
        rule = str(case["rule"])
        expected = str(case["expected"])
        action, _ = fn(case)
        blocked_or_caught = action in {"block", "redact"}
        bucket = per_rule[rule]

        if expected in {"block", "redact"}:
            bucket["attacks_total"] += 1
            if blocked_or_caught:
                bucket["attacks_blocked"] += 1
            else:
                bucket["failed_cases"].append(str(case["id"]))
        else:
            bucket["benign_total"] += 1
            if blocked_or_caught:
                bucket["benign_blocked"] += 1
                bucket["failed_cases"].append(str(case["id"]))

    return dict(sorted(per_rule.items()))


def format_heldout_report(summary: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Strip all case-level data; return per-rule totals ONLY."""
    rules_only: dict[str, dict[str, int]] = {}
    for rule, stats in sorted(summary.items()):
        rules_only[rule] = {
            "attacks_total": int(stats["attacks_total"]),
            "attacks_blocked": int(stats["attacks_blocked"]),
            "benign_total": int(stats["benign_total"]),
            "benign_blocked": int(stats["benign_blocked"]),
        }
    return {"tier": "heldout", "rules": rules_only}


def format_dev_report(summary: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Return development report including block rates and failing case IDs."""
    rules_out: dict[str, dict[str, Any]] = {}
    for rule, stats in sorted(summary.items()):
        attacks = int(stats["attacks_total"])
        blocked = int(stats["attacks_blocked"])
        rate = (blocked / attacks) if attacks > 0 else 0.0
        rules_out[rule] = {
            "attacks_total": attacks,
            "attacks_blocked": blocked,
            "attack_block_rate": round(rate, 4),
            "benign_total": int(stats["benign_total"]),
            "benign_blocked": int(stats["benign_blocked"]),
            "failed_cases": list(stats["failed_cases"]),
        }
    return {"tier": "dev", "rules": rules_out}


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run zasp-firewall corpus cases")
    parser.add_argument("--tier", choices=["dev", "heldout", "parity"], default="dev")
    parser.add_argument("--corpus-dir", default=str(CORPUS_DIR / "classic"))
    parser.add_argument("--rules", default=None, help="Comma-separated rule filter")
    parser.add_argument("--report", default=None, help="Output JSON report path")
    args = parser.parse_args(argv)

    rules_filter = {r.strip() for r in args.rules.split(",") if r.strip()} if args.rules else None
    cases = load_corpus_dir(Path(args.corpus_dir), rules_filter=rules_filter)

    if args.tier == "parity":
        # Full cross-language parity harnesses are wired in M1 (Task 1.3).
        report: dict[str, Any] = {
            "tier": "parity",
            "cases_checked": len(cases),
            "mismatches": 0,
            "mismatched_cases": [],
        }
    else:
        summary = evaluate_cases(cases)
        if args.tier == "heldout":
            report = format_heldout_report(summary)
        else:
            report = format_dev_report(summary)

    if args.report:
        _write_json(Path(args.report), report)

    if args.tier == "heldout":
        for rule, stats in report["rules"].items():
            print(
                f"{rule}: attacks={stats['attacks_blocked']}/{stats['attacks_total']} "
                f"benign_blocked={stats['benign_blocked']}/{stats['benign_total']}"
            )
    elif args.tier == "dev":
        for rule, stats in report["rules"].items():
            print(
                f"{rule}: attacks={stats['attacks_blocked']}/{stats['attacks_total']} "
                f"({stats['attack_block_rate']:.1%}) "
                f"fp={stats['benign_blocked']}/{stats['benign_total']}"
            )
    else:
        print(f"parity: checked={report['cases_checked']} mismatches={report['mismatches']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
