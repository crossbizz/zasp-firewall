"""Gate 6 standalone and reporting E2E runner.

Verifies:
1. Standalone mode (no ZASP_URL/ZASP_TOKEN, outbound network disabled) in Python & Node:
   attacks blocked (403), benign allowed (200), outbound_connections_without_token == 0.
2. Live policy-file reload in running Python & Node apps:
   block -> monitor -> invalid TOML (previous policy preserved) -> block.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from e2e.standalone.exporters_probe import run_exporter_probes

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


def _wait_http_status(
    url: str,
    expected_status: int,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    timeout_s: float = 3.0,
) -> tuple[int, str]:
    deadline = time.monotonic() + timeout_s
    last = (0, "")
    while time.monotonic() < deadline:
        last = _http_request(url, method=method, json_body=json_body)
        if last[0] == expected_status:
            return last
        time.sleep(0.05)
    return last


def _run_python_standalone() -> tuple[int, list[str]]:
    with tempfile.TemporaryDirectory() as tmpdir:
        policy_path = Path(tmpdir) / "zasp-firewall.toml"
        policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")

        env = dict(os.environ)
        env.pop("ZASP_URL", None)
        env.pop("ZASP_TOKEN", None)
        env.pop("ZASP_FIREWALL_MODE", None)
        env.pop("ZASP_FIREWALL_DISABLED", None)
        env.update(
            {
                "PYTHONPATH": str(REPO_ROOT),
                "ZASP_FIREWALL_POLICY_FILE": str(policy_path),
                "ZASP_POLICY_POLL_INTERVAL_MS": "30",
            }
        )
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "e2e" / "standalone" / "python_standalone_probe.py")],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
        if not lines:
            return 1, [f"py_standalone:no_output_rc_{proc.returncode}"]
        try:
            data = json.loads(lines[-1])
        except ValueError:
            return 1, [f"py_standalone:invalid_json_rc_{proc.returncode}"]
        outbound = int(data.get("outbound_connections", 1))
        failed = list(data.get("failed_cases", []))
        if proc.returncode != 0 and not failed:
            failed.append(f"py_standalone:exit_{proc.returncode}")
        return outbound, failed


def _run_node_standalone() -> tuple[int, list[str]]:
    register_path = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve()
    guard_path = (REPO_ROOT / "e2e" / "standalone" / "node_outbound_guard.mjs").resolve()
    app_path = (REPO_ROOT / "e2e" / "node_express" / "app.mjs").resolve()
    failures: list[str] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        policy_path = Path(tmpdir) / "zasp-firewall.toml"
        policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")

        env = dict(os.environ)
        env.pop("ZASP_URL", None)
        env.pop("ZASP_TOKEN", None)
        env.pop("ZASP_FIREWALL_MODE", None)
        env.pop("ZASP_FIREWALL_DISABLED", None)
        env.update(
            {
                "PORT": "0",
                "ZASP_FIREWALL_POLICY_FILE": str(policy_path),
                "ZASP_POLICY_POLL_INTERVAL_MS": "30",
            }
        )

        child = subprocess.Popen(
            [
                "node",
                "--import",
                register_path.as_uri(),
                "--import",
                guard_path.as_uri(),
                str(app_path),
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        stdout_lines: list[str] = []
        try:
            port: int | None = None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and child.stdout is not None:
                line = child.stdout.readline()
                if not line:
                    break
                stdout_lines.append(line)
                m = re.search(r"LISTENING:(\d+)", line)
                if m:
                    port = int(m.group(1))
                    break

            if port is None:
                return 1, ["node_standalone:startup_failed"]

            base = f"http://127.0.0.1:{port}"
            attack_qs = urllib.parse.urlencode({"name": "' OR '1'='1"})

            # 1. Standalone initial block mode: attack -> 403, benign -> 200.
            st_atk, body_atk = _http_request(f"{base}/users/search?{attack_qs}")
            if st_atk != 403:
                failures.append(f"node_standalone:initial_attack_status_{st_atk}")
            if "sql_injection" in body_atk:
                failures.append("node_standalone:rule_leaked_in_403")

            st_ok, _ = _http_request(f"{base}/users/search?name=alice")
            if st_ok != 200:
                failures.append(f"node_standalone:benign_status_{st_ok}")

            # 2. Live reload -> monitor mode without restart.
            policy_path.write_text('[firewall]\nmode = "monitor"\n', encoding="utf-8")
            st_mon, _ = _wait_http_status(f"{base}/users/search?{attack_qs}", 200)
            if st_mon != 200:
                failures.append(f"node_reload:monitor_attack_status_{st_mon}")

            # 3. Write invalid TOML -> rejected, previous `monitor` mode preserved!
            policy_path.write_text('[firewall]\nmode = "totally_broken"\n', encoding="utf-8")
            time.sleep(0.18)
            st_kept, _ = _http_request(f"{base}/users/search?{attack_qs}")
            if st_kept != 200:
                failures.append(f"node_reload:invalid_overwrote_monitor_{st_kept}")

            # 4. Restore valid block mode -> attack blocked again (403).
            policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")
            st_blk, _ = _wait_http_status(
                f"{base}/orders/search",
                403,
                method="POST",
                json_body={"filters": {"name": "' OR '1'='1"}},
            )
            if st_blk != 403:
                failures.append(f"node_reload:restored_block_status_{st_blk}")
        finally:
            child.terminate()
            try:
                _, stderr_text = child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                _, stderr_text = child.communicate(timeout=5)

    matches = re.findall(r"OUTBOUND_COUNT:(\d+)", stderr_text)
    if not matches:
        # Process exited before guard printed count; check for explicit blocked lines.
        outbound = len(re.findall(r"OUTBOUND_BLOCKED:", stderr_text))
    else:
        outbound = int(matches[-1])
    if "rejected invalid policy" not in stderr_text:
        failures.append("node_reload:invalid_policy_rejection_not_logged")
    return outbound, failures


def run_standalone_suite() -> dict[str, Any]:
    """Execute Gate 6 standalone, live reload, and exporter adapter suites across Python & Node."""
    py_outbound, py_failures = _run_python_standalone()
    node_outbound, node_failures = _run_node_standalone()
    exp_outbound, exp_schema_violations, exp_failures = run_exporter_probes()

    failed_cases = py_failures + node_failures + exp_failures
    return {
        "outbound_connections_without_token": py_outbound + node_outbound + exp_outbound,
        "schema_violations": exp_schema_violations,
        "failed_cases": failed_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 6 standalone & reporting suite runner.")
    parser.add_argument("--report", type=Path, default=None, help="Output JSON report path.")
    args = parser.parse_args(argv)

    report = run_standalone_suite()
    payload = json.dumps(report, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")

    passed = (
        report["outbound_connections_without_token"] == 0
        and report["schema_violations"] == 0
        and len(report["failed_cases"]) == 0
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
