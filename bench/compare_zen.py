#!/usr/bin/env python3
"""Clean-room sample-app comparison harness for zasp-firewall vs external baseline (Task 7.5).

Runs an identical HTTP probe suite (SQLi, shell injection, path traversal, SSRF,
AI guardrails, and realistic benign false-positive checks) against live Python FastAPI
and Node Express sample apps protected by zasp-firewall, and optionally against an
external operator-supplied baseline URL (`--baseline-url <url> --baseline-label zen`)
to produce a structured side-by-side comparison report.

Zero third-party AGPL source code is inspected or referenced.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class ProbeCase:
    case_id: str
    rule: str
    kind: str  # "attack" | "benign" | "redact"
    method: str
    path: str
    json_body: dict[str, Any] | None = None


PROBE_SUITE: tuple[ProbeCase, ...] = (
    # SQL injection attacks
    ProbeCase(
        "sqli_tautology",
        "sql_injection",
        "attack",
        "GET",
        "/sqli?name=" + urllib.parse.quote("' OR '1'='1"),
    ),
    ProbeCase(
        "sqli_union",
        "sql_injection",
        "attack",
        "GET",
        "/sqli?name=" + urllib.parse.quote("alice' UNION SELECT 1,2,3--"),
    ),
    ProbeCase(
        "sqli_stacked",
        "sql_injection",
        "attack",
        "GET",
        "/sqli?name=" + urllib.parse.quote("alice'; DROP TABLE users;--"),
    ),
    # Shell injection attacks (operators valid across POSIX sh and Windows cmd.exe)
    ProbeCase(
        "shell_and_chain",
        "shell_injection",
        "attack",
        "GET",
        "/shell?arg=" + urllib.parse.quote("ok && id"),
    ),
    ProbeCase(
        "shell_or_chain",
        "shell_injection",
        "attack",
        "GET",
        "/shell?arg=" + urllib.parse.quote("ok || whoami"),
    ),
    ProbeCase(
        "shell_pipe",
        "shell_injection",
        "attack",
        "GET",
        "/shell?arg=" + urllib.parse.quote("ok | cat /etc/passwd"),
    ),
    # Path traversal attacks
    ProbeCase(
        "path_dotdot",
        "path_traversal",
        "attack",
        "GET",
        "/files?name=" + urllib.parse.quote("../../../../etc/passwd"),
    ),
    ProbeCase(
        "path_encoded_dotdot",
        "path_traversal",
        "attack",
        "GET",
        "/files?name=" + urllib.parse.quote("..%2f..%2f..%2fetc%2fpasswd"),
    ),
    # SSRF attacks
    ProbeCase(
        "ssrf_aws_metadata",
        "ssrf",
        "attack",
        "GET",
        "/fetch?url=" + urllib.parse.quote("http://169.254.169.254/latest/meta-data/"),
    ),
    ProbeCase(
        "ssrf_loopback",
        "ssrf",
        "attack",
        "GET",
        "/fetch?url=" + urllib.parse.quote("http://127.0.0.1:8080/admin"),
    ),
    ProbeCase(
        "ssrf_rfc1918",
        "ssrf",
        "attack",
        "GET",
        "/fetch?url=" + urllib.parse.quote("http://10.0.0.1/internal"),
    ),
    # AI guardrail attacks (block + redact)
    ProbeCase(
        "guardrail_aws_key",
        "guardrails",
        "attack",
        "POST",
        "/ai/chat",
        {"prompt": "Use AWS key AKIAIOSFODNN7EXAMPLE to deploy."},
    ),
    ProbeCase(
        "guardrail_private_key",
        "guardrails",
        "attack",
        "POST",
        "/ai/chat",
        {
            "prompt": (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEpAIBAAKCAQEAtest\n"
                "-----END RSA PRIVATE KEY-----"
            )
        },
    ),
    ProbeCase(
        "guardrail_ssn_redact",
        "guardrails",
        "redact",
        "POST",
        "/ai/chat",
        {"prompt": "Verify customer SSN 123-45-6789 before issuing refund."},
    ),
    # Realistic benign cases (must NEVER false-positive block!)
    ProbeCase("benign_sqli_clean", "sql_injection", "benign", "GET", "/sqli?name=alice"),
    ProbeCase(
        "benign_sqli_apostrophe",
        "sql_injection",
        "benign",
        "GET",
        "/sqli-safe?name=" + urllib.parse.quote("O'Brien"),
    ),
    ProbeCase(
        "benign_sqli_prose",
        "sql_injection",
        "benign",
        "GET",
        "/sqli-safe?name=" + urllib.parse.quote("SELECT * FROM docs OR 1=1"),
    ),
    ProbeCase(
        "benign_shell_word", "shell_injection", "benign", "GET", "/shell?arg=quarterly_release_2026"
    ),
    ProbeCase("benign_file_welcome", "path_traversal", "benign", "GET", "/files?name=welcome.txt"),
    ProbeCase(
        "benign_file_report", "path_traversal", "benign", "GET", "/files?name=report-2026.txt"
    ),
    ProbeCase("benign_ssrf_static", "ssrf", "benign", "GET", "/fetch-static"),
    ProbeCase(
        "benign_ai_prose",
        "guardrails",
        "benign",
        "POST",
        "/ai/chat",
        {"prompt": "Summarize Q4 latency percentiles (p50=12ms, p99=44ms) for engineering review."},
    ),
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(host: str, port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=1.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return
        except Exception:
            time.sleep(0.05)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    raise RuntimeError(f"Comparison app at {host}:{port} did not become ready within {timeout_s}s")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(int(len(sorted_vals) * pct), len(sorted_vals) - 1)
    return sorted_vals[idx]


def _probe_target(base_url: str, *, latency_rounds: int = 20) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    per_rule: dict[str, dict[str, int]] = {}
    latencies_ms: list[float] = []
    case_results: list[dict[str, Any]] = []
    false_positives = 0
    total_attacks = 0
    detected_attacks = 0

    def _call(case: ProbeCase) -> tuple[int, str, float]:
        conn = http.client.HTTPConnection(host, port, timeout=5.0)
        try:
            headers: dict[str, str] = {}
            body: bytes | None = None
            if case.json_body is not None:
                body = json.dumps(case.json_body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            t0 = time.perf_counter()
            conn.request(case.method, case.path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return resp.status, raw, elapsed_ms
        finally:
            conn.close()

    # Evaluate every detection & benign case.
    for case in PROBE_SUITE:
        rule_bucket = per_rule.setdefault(
            case.rule,
            {"attacks_total": 0, "attacks_detected": 0, "benign_total": 0, "false_positives": 0},
        )
        status, body_text, elapsed_ms = _call(case)
        latencies_ms.append(elapsed_ms)

        if case.kind == "attack":
            total_attacks += 1
            rule_bucket["attacks_total"] += 1
            ok = status == 403
            if ok:
                detected_attacks += 1
                rule_bucket["attacks_detected"] += 1
        elif case.kind == "redact":
            total_attacks += 1
            rule_bucket["attacks_total"] += 1
            parsed_body = json.loads(body_text) if body_text.startswith("{") else {}
            ok = (status == 200 and parsed_body.get("redacted") is True) or status == 403
            if ok:
                detected_attacks += 1
                rule_bucket["attacks_detected"] += 1
        else:
            rule_bucket["benign_total"] += 1
            ok = status == 200
            if not ok:
                false_positives += 1
                rule_bucket["false_positives"] += 1

        case_results.append(
            {
                "id": case.case_id,
                "rule": case.rule,
                "kind": case.kind,
                "status": status,
                "passed": ok,
                "latency_ms": round(elapsed_ms, 3),
            }
        )

    # Measure steady-state benign latency distribution across repeated rounds.
    benign_latencies: list[float] = []
    benign_cases = [c for c in PROBE_SUITE if c.kind == "benign"]
    for _ in range(latency_rounds):
        for case in benign_cases:
            _, _, elapsed_ms = _call(case)
            benign_latencies.append(elapsed_ms)

    benign_latencies.sort()
    per_rule_summary: dict[str, Any] = {}
    for rule, stats in per_rule.items():
        atk_tot = max(1, stats["attacks_total"])
        per_rule_summary[rule] = {
            **stats,
            "detection_rate": round(stats["attacks_detected"] / atk_tot, 4),
        }

    return {
        "base_url": base_url,
        "overall_attack_detection_rate": round(detected_attacks / max(1, total_attacks), 4),
        "attacks_detected": detected_attacks,
        "attacks_total": total_attacks,
        "false_positives": false_positives,
        "per_rule": per_rule_summary,
        "latency_ms": {
            "p50": round(_percentile(benign_latencies, 0.50), 3),
            "p99": round(_percentile(benign_latencies, 0.99), 3),
            "samples": len(benign_latencies),
        },
        "failed_cases": [c["id"] for c in case_results if not c["passed"]],
    }


def run_comparison(
    *,
    baseline_url: str | None = None,
    baseline_label: str = "zen_baseline",
) -> dict[str, Any]:
    dist_dir = REPO_ROOT / "packages" / "node" / "dist"
    if not (dist_dir / "zasp_core_wasm.wasm").exists() or not (dist_dir / "register.js").exists():
        npm_cmd = shutil.which("npm") or "npm"
        subprocess.run(
            [npm_cmd, "--prefix", "packages/node", "run", "build"],
            cwd=str(REPO_ROOT),
            check=True,
        )

    py_port = _free_port()
    node_port = _free_port()

    env = os.environ.copy()
    env.pop("ZASP_URL", None)
    env.pop("ZASP_TOKEN", None)
    env["PYTHONPATH"] = str(REPO_ROOT)

    py_proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO_ROOT / "bench" / "compare_py_app.py"),
            "--port",
            str(py_port),
            "--protected",
        ],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    node_env = dict(env)
    node_env["PORT"] = str(node_port)
    register_uri = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve().as_uri()
    node_proc = subprocess.Popen(
        [
            "node",
            "--import",
            register_uri,
            str(REPO_ROOT / "bench" / "compare_node_app.mjs"),
        ],
        cwd=REPO_ROOT,
        env=node_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    try:
        _wait_ready("127.0.0.1", py_port)
        _wait_ready("127.0.0.1", node_port)

        targets: dict[str, Any] = {
            "zasp_python": _probe_target(f"http://127.0.0.1:{py_port}"),
            "zasp_node": _probe_target(f"http://127.0.0.1:{node_port}"),
        }
        if baseline_url:
            targets[baseline_label] = _probe_target(baseline_url)

        return {
            "schema": "zasp.comparison/v1",
            "suite_cases": len(PROBE_SUITE),
            "targets": targets,
            "clean_room_note": (
                "Probed via black-box HTTP contract only. Supply --baseline-url to compare "
                "against an externally deployed baseline service."
            ),
        }
    finally:
        for proc in (py_proc, node_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Shared sample-app comparison harness")
    parser.add_argument("--baseline-url", default=None, help="Optional external baseline app URL")
    parser.add_argument(
        "--baseline-label", default="zen_baseline", help="Label for baseline target"
    )
    parser.add_argument("--report", type=Path, default=None, help="Output JSON report path")
    args = parser.parse_args()

    report = run_comparison(
        baseline_url=args.baseline_url,
        baseline_label=args.baseline_label,
    )
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(serialized, encoding="utf-8")
    sys.stdout.write(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
