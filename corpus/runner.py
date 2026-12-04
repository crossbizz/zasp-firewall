"""Corpus runner supporting dev, heldout (totals-only), and parity tiers."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from corpus.loader import CORPUS_DIR, load_corpus_dir  # noqa: E402

VerdictTuple = tuple[str, str | None, str | None]
Evaluator = Callable[[dict[str, Any]], VerdictTuple]


def _python_core_evaluator() -> Evaluator:
    """Use the compiled zasp_firewall._core Rust PyO3 Engine."""
    from zasp_firewall import _core
    from zasp_firewall.config import AgentConfig

    engine = _core.Engine()

    def _eval_mcp(case: dict[str, Any]) -> VerdictTuple:
        spec = case.get("mcp")
        if not isinstance(spec, dict):
            return "allow", None, None
        req: dict[str, Any] = {
            "server_identity": str(spec.get("server_identity", "")),
            "tool_name": str(spec.get("tool", "")),
            "sink_package": "mcp",
            "sink_operation": "call_tool",
        }
        for src_key, dst_key in (
            ("role", "role"),
            ("risk", "tool_risk"),
            ("read_only_hint", "read_only_hint"),
            ("destructive_hint", "destructive_hint"),
            ("open_world_hint", "open_world_hint"),
            ("description", "tool_description"),
            ("schema_descriptions", "schema_descriptions"),
            ("arguments", "arguments_text"),
        ):
            val = spec.get(src_key)
            if val is not None:
                req[dst_key] = val
        req_json = json.dumps(req)
        mcp_cfg = spec.get("config")
        if isinstance(mcp_cfg, dict):
            base_cfg = json.loads(AgentConfig(mode="block").to_core_config_json())
            base_cfg["mcp"] = mcp_cfg
            target = _core.Engine(json.dumps(base_cfg))
        else:
            target = engine
        parsed = json.loads(target.authorize_mcp_tool_json(req_json))
        return (
            str(parsed.get("action", "allow")),
            parsed.get("rule_id"),
            parsed.get("redacted_text"),
        )

    def _eval_tenant_idor(case: dict[str, Any]) -> VerdictTuple:
        spec = case.get("tenant_idor")
        if not isinstance(spec, dict):
            return "allow", None, None
        base_cfg = json.loads(AgentConfig(mode="block").to_core_config_json())
        base_cfg["tenant_idor"] = {
            "mode": str(spec.get("mode") or "block"),
            "protected_tables": list(spec.get("protected_tables", [])),
        }
        target = _core.Engine(json.dumps(base_cfg))
        req: dict[str, Any] = {
            "sql": str(case.get("payload", "")),
            "dialect": case.get("dialect"),
            "tenant_id": str(spec.get("tenant_id", "")),
            "sink_package": "sql",
            "sink_operation": "execute",
        }
        if spec.get("params") is not None:
            req["params"] = [str(p) for p in spec["params"]]
        if isinstance(spec.get("named_params"), dict):
            req["named_params"] = {str(k): str(v) for k, v in spec["named_params"].items()}
        parsed = json.loads(target.check_tenant_idor_json(json.dumps(req)))
        return (
            str(parsed.get("action", "allow")),
            parsed.get("rule_id"),
            parsed.get("redacted_text"),
        )

    def _eval(case: dict[str, Any]) -> VerdictTuple:
        if isinstance(case.get("tenant_idor"), dict):
            return _eval_tenant_idor(case)
        if case.get("sink") == "mcp":
            return _eval_mcp(case)
        argv = case.get("argv")
        ips: list[str] = []
        if isinstance(case.get("resolved_ips"), list):
            ips.extend(str(ip) for ip in case["resolved_ips"] if ip)
        if case.get("resolved_ip"):
            single = str(case["resolved_ip"])
            if single not in ips:
                ips.append(single)
        action, rule, redacted = engine.check_raw(
            list(case.get("inputs", [])),
            str(case.get("sink", "")),
            str(case.get("payload", "")),
            case.get("dialect"),
            list(argv) if isinstance(argv, list) else None,
            ips if ips else None,
        )
        return str(action), rule, redacted

    return _eval


def _run_batch_subprocess(cmd: list[str], cases: list[dict[str, Any]]) -> dict[str, VerdictTuple]:
    payload = json.dumps(cases)
    resolved = [shutil.which(cmd[0]) or cmd[0], *cmd[1:]] if cmd else cmd
    proc = subprocess.run(
        resolved,
        cwd=str(ROOT),
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Corpus evaluator {cmd!r} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    parsed = json.loads(proc.stdout)
    results: dict[str, VerdictTuple] = {}
    for item in parsed:
        results[str(item["id"])] = (
            str(item["action"]),
            item.get("rule_id"),
            item.get("redacted_text"),
        )
    return results


def _run_rust_evaluator(cases: list[dict[str, Any]]) -> dict[str, VerdictTuple]:
    return _run_batch_subprocess(
        ["cargo", "run", "--quiet", "-p", "zasp-core", "--example", "corpus_eval"],
        cases,
    )


def _run_node_evaluator(cases: list[dict[str, Any]]) -> dict[str, VerdictTuple]:
    runner_js = ROOT / "packages" / "node" / "dist" / "corpus-runner.js"
    wasm_path = ROOT / "packages" / "node" / "dist" / "zasp_core_wasm.wasm"
    if not runner_js.exists() or not wasm_path.exists():
        npm_bin = shutil.which("npm") or "npm"
        build = subprocess.run(
            [npm_bin, "--prefix", "packages/node", "run", "build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=180,
        )
        if build.returncode != 0:
            raise RuntimeError(f"Node build failed: {build.stderr.strip()}")
    return _run_batch_subprocess(["node", str(runner_js)], cases)


def evaluate_parity(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Run Rust, Python, and Node engines on every case and report any discrepancies."""
    py_eval = _python_core_evaluator()
    py_results = {str(c["id"]): py_eval(c) for c in cases}
    rust_results = _run_rust_evaluator(cases)
    node_results = _run_node_evaluator(cases)

    mismatched: list[str] = []
    for case in cases:
        cid = str(case["id"])
        r = rust_results.get(cid)
        p = py_results.get(cid)
        n = node_results.get(cid)
        if not (r == p == n):
            mismatched.append(cid)

    return {
        "tier": "parity",
        "engines": ["rust", "python", "node"],
        "cases_checked": len(cases),
        "mismatches": len(mismatched),
        "mismatched_cases": mismatched,
    }


def _is_expected_detection_met(
    case: dict[str, Any],
    action: str,
    rule_id: str | None,
    redacted: str | None,
) -> bool:
    expected = str(case["expected"])
    expected_rule = case.get("expected_rule")
    expected_redacted = case.get("expected_redacted")

    if expected == "monitor":
        if expected_rule:
            return action == "monitor" and rule_id == expected_rule
        return action in {"monitor", "redact", "block"}

    if expected == "redact":
        if expected_rule:
            if action != "redact" or rule_id != expected_rule or redacted is None:
                return False
            if f"[REDACTED:{expected_rule}]" not in redacted:
                return False
            if expected_redacted is not None and redacted != expected_redacted:
                return False
            return True
        return action in {"redact", "block"}

    if expected == "block":
        if expected_rule:
            return action == "block" and rule_id == expected_rule
        if case.get("sink") == "llm":
            return action in {"block", "redact"}
        return action == "block"

    return False


def evaluate_cases(
    cases: list[dict[str, Any]],
    evaluator: Evaluator | None = None,
    *,
    rules_filter: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Run cases against the engine and collect per-rule detection counts."""
    fn = evaluator or _python_core_evaluator()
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
        raw_rule = str(case["rule"])
        if (
            rules_filter
            and "guardrails" in rules_filter
            and raw_rule.startswith(("pii.", "secret.", "injection."))
        ):
            rule = "guardrails"
        elif (
            rules_filter
            and "mcp" in rules_filter
            and (raw_rule == "mcp" or raw_rule.startswith("mcp."))
        ):
            rule = "mcp"
        else:
            rule = raw_rule

        expected = str(case["expected"])
        action, rule_id, redacted = fn(case)
        bucket = per_rule[rule]

        if expected in {"block", "redact", "monitor"}:
            bucket["attacks_total"] += 1
            if _is_expected_detection_met(case, action, rule_id, redacted):
                bucket["attacks_blocked"] += 1
            else:
                bucket["failed_cases"].append(str(case["id"]))
        else:
            bucket["benign_total"] += 1
            is_fp = (
                action != "allow"
                if case.get("sink") in {"llm", "mcp"}
                else action in {"block", "redact"}
            )
            if is_fp:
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
    parser.add_argument("--corpus-dir", default=str(CORPUS_DIR))
    parser.add_argument("--rules", default=None, help="Comma-separated rule filter")
    parser.add_argument("--report", default=None, help="Output JSON report path")
    args = parser.parse_args(argv)

    rules_filter = {r.strip() for r in args.rules.split(",") if r.strip()} if args.rules else None
    cases = load_corpus_dir(Path(args.corpus_dir), rules_filter=rules_filter)

    if args.tier == "parity":
        report = evaluate_parity(cases)
    else:
        summary = evaluate_cases(cases, rules_filter=rules_filter)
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
