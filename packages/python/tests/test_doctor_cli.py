"""Task 6.5 tests: `zasp-firewall doctor` and `zasp-firewall run -- <cmd>` in Python."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from spec.validator import validate_document  # noqa: E402
from tools.mock_zasp.server import MockZaspServer  # noqa: E402

from zasp_firewall.doctor import run_doctor  # noqa: E402


def _run_cli(
    args: list[str],
    *,
    env_overrides: dict[str, str | None] | None = None,
    cwd: Path | None = None,
    use_script: bool = False,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for k in (
        "ZASP_URL",
        "ZASP_TOKEN",
        "ZASP_FIREWALL_POLICY_FILE",
        "ZASP_FIREWALL_MODE",
        "ZASP_FIREWALL_DISABLED",
        "ZASP_DOCTOR_VERSION_OVERRIDES",
    ):
        env.pop(k, None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v

    if use_script:
        script_name = "zasp-firewall.exe" if sys.platform == "win32" else "zasp-firewall"
        script_path = Path(sys.executable).parent / script_name
        if not script_path.exists():
            found = shutil.which("zasp-firewall")
            if found:
                script_path = Path(found)
        cmd = [str(script_path), *args]
    else:
        cmd = [sys.executable, "-m", "zasp_firewall", *args]

    return subprocess.run(
        cmd,
        cwd=cwd or REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def test_doctor_healthy_standalone_zero_outbound() -> None:
    outbound_attempts: list[object] = []
    orig_connect = socket.socket.connect

    def _guard_connect(self: socket.socket, address: object) -> None:
        outbound_attempts.append(address)
        raise AssertionError(f"unexpected outbound connection in standalone doctor: {address}")

    with tempfile.TemporaryDirectory() as tmp:
        socket.socket.connect = _guard_connect  # type: ignore[method-assign]
        try:
            report = run_doctor(cwd=Path(tmp), env={})
        finally:
            socket.socket.connect = orig_connect  # type: ignore[method-assign]

        assert report.ok is True
        assert outbound_attempts == []
        assert _last_line(report.format_output()) == "All good"

        res = _run_cli(["doctor"], cwd=Path(tmp), use_script=True)
        assert res.returncode == 0, f"stderr={res.stderr}\nstdout={res.stdout}"
        assert "hooked:" in res.stdout.lower()
        assert "not configured" in res.stdout.lower()
        assert _last_line(res.stdout) == "All good"


def test_doctor_with_mock_zasp_sends_schema_valid_test_event_and_never_prints_token() -> None:
    token = "zasp_sensor_v1.doctor_secret_py_888"
    with MockZaspServer(valid_tokens={token}) as srv, tempfile.TemporaryDirectory() as tmp:
        res = _run_cli(
            ["doctor"],
            env_overrides={"ZASP_URL": srv.url, "ZASP_TOKEN": token},
            cwd=Path(tmp),
        )
        assert res.returncode == 0, f"stderr={res.stderr}\nstdout={res.stdout}"
        assert _last_line(res.stdout) == "All good"
        assert token not in res.stdout
        assert token not in res.stderr

        assert len(srv.state.events) == 1
        assert srv.state.schema_violations == []
        assert srv.state.canary_hits == []
        ev = srv.state.events[0]
        assert ev["rule_id"] == "doctor.test"
        batch = {
            "schema": "zasp.firewall.events/v1",
            "instance_id": "doctor-verify",
            "events": [ev],
        }
        assert validate_document("events", batch, reporting_mode="metadata_only") == []


def test_doctor_reports_invalid_policy_file_with_one_fix() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bad_policy = Path(tmp) / "zasp-firewall.toml"
        bad_policy.write_text('[firewall]\nmode = "nonsense_mode"\n', encoding="utf-8")

        res = _run_cli(["doctor"], cwd=Path(tmp))
        assert res.returncode == 1
        assert "nonsense_mode" in res.stdout or "invalid" in res.stdout.lower()
        assert _last_line(res.stdout).startswith("Fix: ")


def test_doctor_reports_partial_zasp_env_auth_failure_and_unreachable_server() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        r_no_url = _run_cli(
            ["doctor"],
            env_overrides={"ZASP_TOKEN": "tok-only-secret"},
            cwd=Path(tmp),
        )
        assert r_no_url.returncode == 1
        assert "tok-only-secret" not in r_no_url.stdout
        assert _last_line(r_no_url.stdout).startswith("Fix: ")
        assert "ZASP_URL" in _last_line(r_no_url.stdout)

        r_no_tok = _run_cli(
            ["doctor"],
            env_overrides={"ZASP_URL": "http://127.0.0.1:9999"},
            cwd=Path(tmp),
        )
        assert r_no_tok.returncode == 1
        assert _last_line(r_no_tok.stdout).startswith("Fix: ")
        assert "ZASP_TOKEN" in _last_line(r_no_tok.stdout)

        with MockZaspServer(valid_tokens={"expected-valid-token"}) as srv:
            wrong_tok = "wrong-secret-token-py"
            r_auth = _run_cli(
                ["doctor"],
                env_overrides={"ZASP_URL": srv.url, "ZASP_TOKEN": wrong_tok},
                cwd=Path(tmp),
            )
            assert r_auth.returncode == 1
            assert wrong_tok not in r_auth.stdout
            assert wrong_tok not in r_auth.stderr
            assert _last_line(r_auth.stdout).startswith("Fix: ")
            assert "401" in _last_line(r_auth.stdout) or "ZASP_TOKEN" in _last_line(r_auth.stdout)

        r_conn = _run_cli(
            ["doctor"],
            env_overrides={"ZASP_URL": "http://127.0.0.1:1", "ZASP_TOKEN": "some-tok"},
            cwd=Path(tmp),
        )
        assert r_conn.returncode == 1
        assert "some-tok" not in r_conn.stdout
        assert _last_line(r_conn.stdout).startswith("Fix: ")
        assert "ZASP_URL" in _last_line(r_conn.stdout)


def test_doctor_reports_unsupported_driver_version_with_one_fix() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        overrides = json.dumps({"psycopg2": "1.5.0"})
        res = _run_cli(
            ["doctor"],
            env_overrides={"ZASP_DOCTOR_VERSION_OVERRIDES": overrides},
            cwd=Path(tmp),
        )
        assert res.returncode == 1
        assert "psycopg2@1.5.0" in res.stdout
        assert ">=2.8.0,<3.0.0" in res.stdout
        assert _last_line(res.stdout).startswith("Fix: ")
        assert "psycopg2" in _last_line(res.stdout)


def test_python_cli_run_auto_protects_without_code_changes() -> None:
    probe_code = """
import json, sqlite3
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.runtime import get_runtime

rt = get_runtime()
conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE u (name TEXT)")
ctx = RequestContext(method="GET", route="/u")
ctx.add_input("query", "name", "' OR '1'='1")
tok = set_request_context(ctx)
blocked = False
try:
    try:
        conn.execute("SELECT * FROM u WHERE name = '' OR '1'='1'")
    except FirewallBlockedError:
        blocked = True
finally:
    reset_request_context(tok)
print(json.dumps({"protected": rt.protected, "blocked": blocked}))
"""
    res = _run_cli(["run", "--", sys.executable, "-c", probe_code], use_script=True)
    assert res.returncode == 0, f"stderr={res.stderr}\nstdout={res.stdout}"
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert data["protected"] is True
    assert data["blocked"] is True
