"""Gate 4 privacy audit runner: verifies zero canary leakage and zero tokens in logs."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from tools.mock_zasp.canary import DEFAULT_CANARIES, CanaryScanner
from tools.mock_zasp.server import MockZaspServer
from tools.mock_zasp.state import FaultConfig

PRIVACY_TEST_TOKEN = "zasp_live_privacy_audit_secret_token_9f8e7d6c5b4a"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _http_request(
    url: str,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    timeout_s: float = 5.0,
) -> tuple[int, str]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    headers: dict[str, str] = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return int(err.code), err.read().decode("utf-8", errors="replace")


def _run_python_probe(mock_url: str, token: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": str(REPO_ROOT),
            "ZASP_URL": mock_url,
            "ZASP_TOKEN": token,
            "ZASP_FLUSH_INTERVAL_MS": "50",
        }
    )
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "e2e" / "privacy" / "python_probe.py")],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    failures: list[str] = []
    if proc.returncode != 0:
        failures.append(f"python_probe:exit_{proc.returncode}")
        return proc.stdout + "\n" + proc.stderr, [], failures

    try:
        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
        results = list(parsed.get("results", []))
    except (ValueError, IndexError):
        failures.append("python_probe:invalid_output")
        return proc.stdout + "\n" + proc.stderr, [], failures

    return proc.stderr, results, failures


def _run_node_probe(
    mock_url: str,
    token: str,
    mock_zasp: MockZaspServer,
    expected_total_events: int,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    register_path = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve()
    app_path = (REPO_ROOT / "e2e" / "node_express" / "app.mjs").resolve()
    env = dict(os.environ)
    env.update(
        {
            "PORT": "0",
            "ZASP_URL": mock_url,
            "ZASP_TOKEN": token,
            "ZASP_FLUSH_INTERVAL_MS": "50",
        }
    )

    child = subprocess.Popen(
        ["node", "--import", register_path.as_uri(), str(app_path)],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    failures: list[str] = []
    results: list[dict[str, Any]] = []
    stdout_lines: list[str] = []

    try:
        port: int | None = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and child.stdout is not None:
            line = child.stdout.readline()
            if not line:
                break
            stdout_lines.append(line)
            match = re.search(r"LISTENING:(\d+)", line)
            if match:
                port = int(match.group(1))
                break

        if port is None:
            failures.append("node_probe:startup_failed")
            return "".join(stdout_lines), results, failures

        base_url = f"http://127.0.0.1:{port}"
        for idx, (name, canary) in enumerate(DEFAULT_CANARIES.items()):
            attack = f"' OR '{canary}'='{canary}"
            if idx % 2 == 0:
                qs = urllib.parse.urlencode({"name": attack})
                status, body = _http_request(f"{base_url}/users/search?{qs}")
            else:
                status, body = _http_request(
                    f"{base_url}/orders/search",
                    method="POST",
                    json_body={"filters": {"name": attack}},
                )
            results.append({"canary": name, "status": status, "body": body})

        # Exercise Node LLM guardrail data paths (redact + block) with prompt & API key canaries.
        prompt_canary = DEFAULT_CANARIES["prompt"]
        api_key_canary = DEFAULT_CANARIES["api_key"]
        status_r, body_r = _http_request(
            f"{base_url}/ai/chat",
            method="POST",
            json_body={
                "provider": "openai",
                "model": "gpt-4o-mini",
                "prompt": f"Prompt {prompt_canary} with key {api_key_canary}",
            },
        )
        if status_r != 200 or '"redacted":true' not in body_r:
            failures.append(f"node_probe:llm_redact_status_{status_r}")
        status_b, body_b = _http_request(
            f"{base_url}/ai/chat",
            method="POST",
            json_body={
                "provider": "anthropic",
                "model": "claude-3-5-sonnet-20241022",
                "prompt": f"Prompt {prompt_canary} with key AKIAIOSFODNN7EXAMPLE",
            },
        )
        results.append({"canary": "llm_block", "status": status_b, "body": body_b})

        # Exercise Node Bedrock LLM data path (redact + block + discovery) with planted canaries.
        status_br, body_br = _http_request(
            f"{base_url}/ai/chat",
            method="POST",
            json_body={
                "provider": "bedrock",
                "model": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                "prompt": (
                    f"Bedrock prompt {prompt_canary} key {api_key_canary} "
                    f"ssn {DEFAULT_CANARIES['ssn']}"
                ),
            },
        )
        if status_br != 200 or '"redacted":true' not in body_br:
            failures.append(f"node_probe:bedrock_redact_status_{status_br}")
        status_bb, body_bb = _http_request(
            f"{base_url}/ai/chat",
            method="POST",
            json_body={
                "provider": "bedrock",
                "model": "amazon.titan-text-express-v1",
                "prompt": f"Bedrock deploy {prompt_canary} key AKIAIOSFODNN7EXAMPLE",
            },
        )
        results.append({"canary": "bedrock_block", "status": status_bb, "body": body_bb})

        # Exercise Node Google GenAI and Mistral LLM data paths with planted canaries.
        for prov, mdl in (
            ("google", "gemini-2.5-flash"),
            ("mistral", "mistral-large-latest"),
        ):
            st_r, bd_r = _http_request(
                f"{base_url}/ai/chat",
                method="POST",
                json_body={
                    "provider": prov,
                    "model": mdl,
                    "prompt": (
                        f"{prov} prompt {prompt_canary} key {api_key_canary} "
                        f"ssn {DEFAULT_CANARIES['ssn']}"
                    ),
                },
            )
            if st_r != 200 or '"redacted":true' not in bd_r:
                failures.append(f"node_probe:{prov}_redact_status_{st_r}")
            st_b, bd_b = _http_request(
                f"{base_url}/ai/chat",
                method="POST",
                json_body={
                    "provider": prov,
                    "model": mdl,
                    "prompt": f"{prov} deploy {prompt_canary} key AKIAIOSFODNN7EXAMPLE",
                },
            )
            results.append({"canary": f"{prov}_block", "status": st_b, "body": bd_b})

        # Exercise Node MCP stdio args/env + tool argument + discovery inventory privacy path.
        status_m, body_m = _http_request(
            f"{base_url}/mcp/probe",
            method="POST",
            json_body={
                "api_key": api_key_canary,
                "prompt": prompt_canary,
                "ssn": DEFAULT_CANARIES["ssn"],
            },
        )
        results.append({"canary": "mcp_block", "status": status_m, "body": body_m})

        # Exercise Node LangChain tool argument redaction & poisoned tool output blocking.
        status_lc, body_lc = _http_request(
            f"{base_url}/langchain/probe",
            method="POST",
            json_body={
                "api_key": api_key_canary,
                "prompt": prompt_canary,
                "ssn": DEFAULT_CANARIES["ssn"],
            },
        )
        results.append({"canary": "langchain_block", "status": status_lc, "body": body_lc})

        # Repeatedly flush until the injected 503 is exercised and all Node events are delivered
        # BEFORE terminating the Node process (eliminates background-timer/shutdown races).
        flush_deadline = time.monotonic() + 5.0
        while time.monotonic() < flush_deadline:
            _http_request(f"{base_url}/__test/flush", method="POST")
            if len(mock_zasp.state.events) >= expected_total_events:
                break
            time.sleep(0.05)
    finally:
        child.terminate()
        try:
            out_tail, err_text = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            out_tail, err_text = child.communicate(timeout=5)

    combined_logs = "".join(stdout_lines) + (out_tail or "") + "\n" + (err_text or "")
    return combined_logs, results, failures


def run_privacy_audit() -> dict[str, Any]:
    """Run planted canary attacks through Python and Node apps and audit mock server + logs."""
    failed_cases: list[str] = []
    log_canary_scanner = CanaryScanner()
    token_scanner = CanaryScanner(initial={})
    token_scanner._canaries = {"zasp_token": PRIVACY_TEST_TOKEN}

    with MockZaspServer(valid_tokens={PRIVACY_TEST_TOKEN}) as mock_zasp:
        # Inject one transient 503 on Python's first flush so error-path logs are audited too.
        mock_zasp.state.set_fault(
            "/api/v1/firewall/events",
            FaultConfig(status=503, remaining=1),
        )
        py_logs, py_results, py_failures = _run_python_probe(mock_zasp.url, PRIVACY_TEST_TOKEN)
        failed_cases.extend(py_failures)

        # Inject one transient 503 on Node's first flush so Node error-path logs are audited too.
        mock_zasp.state.set_fault(
            "/api/v1/firewall/events",
            FaultConfig(status=503, remaining=1),
        )
        expected_min_events = len(DEFAULT_CANARIES) * 2 + 20
        node_logs, node_results, node_failures = _run_node_probe(
            mock_zasp.url,
            PRIVACY_TEST_TOKEN,
            mock_zasp,
            expected_min_events,
        )
        failed_cases.extend(node_failures)

        server_canary_hits = list(mock_zasp.state.canary_hits)
        schema_violations = list(mock_zasp.state.schema_violations)
        events_received = len(mock_zasp.state.events)
        inventories_received = list(mock_zasp.state.inventories)

    for hit in server_canary_hits:
        failed_cases.append(f"wire_canary:{hit.endpoint}:{hit.canary_name}:{hit.encoding}")
    for err in schema_violations:
        failed_cases.append(f"schema:{err}")
    if events_received < expected_min_events:
        failed_cases.append(f"events_missing:got_{events_received}_expected_{expected_min_events}")
    mcp_server_inventories = [inv for inv in inventories_received if inv.get("mcp_servers")]
    if len(mcp_server_inventories) < 2:
        failed_cases.append(f"mcp_inventories_missing:got_{len(mcp_server_inventories)}_expected_2")

    # Audit HTTP 403 responses from both apps (must block, must not leak canaries or rule_id).
    response_canary_hits = 0
    for lang, res_list in (("python", py_results), ("node", node_results)):
        for item in res_list:
            cname = item.get("canary", "unknown")
            if item.get("status") != 403:
                failed_cases.append(f"{lang}:{cname}:status_{item.get('status')}")
            body_bytes = str(item.get("body", "")).encode("utf-8")
            if b"sql_injection" in body_bytes:
                failed_cases.append(f"{lang}:{cname}:rule_leaked_in_403")
            hits = log_canary_scanner.scan(f"{lang}_http_403", body_bytes)
            response_canary_hits += len(hits)
            for h in hits:
                failed_cases.append(f"response_canary:{lang}:{h.canary_name}:{h.encoding}")

    # Audit stdout/stderr logs from both processes for canaries and ZASP_TOKEN.
    log_canary_hits = 0
    token_hits = 0
    for lang, text in (("python", py_logs), ("node", node_logs)):
        blob = text.encode("utf-8", errors="replace")
        c_hits = log_canary_scanner.scan(f"{lang}_logs", blob)
        log_canary_hits += len(c_hits)
        for h in c_hits:
            failed_cases.append(f"log_canary:{lang}:{h.canary_name}:{h.encoding}")

        t_hits = token_scanner.scan(f"{lang}_logs", blob)
        token_hits += len(t_hits)
        for h in t_hits:
            failed_cases.append(f"token_in_logs:{lang}:{h.encoding}")

    total_canary_hits = len(server_canary_hits) + response_canary_hits + log_canary_hits
    return {
        "canary_hits": total_canary_hits,
        "token_in_logs": token_hits,
        "events_received": events_received,
        "schema_violations": len(schema_violations),
        "failed_cases": failed_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 4 privacy canary & token-in-logs runner.")
    parser.add_argument("--report", type=Path, default=None, help="Output JSON report path.")
    args = parser.parse_args(argv)

    report = run_privacy_audit()
    payload = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")

    passed = (
        report["canary_hits"] == 0
        and report["token_in_logs"] == 0
        and len(report["failed_cases"]) == 0
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
