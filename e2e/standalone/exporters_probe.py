"""Gate 6 E2E exporter probes: FirewallHttpExporter (MockZaspServer) and JsonlFileExporter."""

from __future__ import annotations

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

from spec.validator import validate_document
from tools.mock_zasp.canary import CanaryScanner
from tools.mock_zasp.server import MockZaspServer

REPO_ROOT = Path(__file__).resolve().parents[2]


def _http_call(
    url: str,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    timeout_s: float = 5.0,
) -> tuple[int, str]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return int(err.code), err.read().decode("utf-8", errors="replace")


def _validate_jsonl_file(path: Path, *, label: str) -> tuple[int, list[str]]:
    violations = 0
    failures: list[str] = []
    if not path.is_file():
        return 0, [f"{label}:jsonl_file_missing"]
    raw_bytes = path.read_bytes()
    scanner = CanaryScanner()
    hits = scanner.scan(label, b"", raw_bytes, raw_bytes)
    if hits:
        failures.append(f"{label}:canary_leaked_in_jsonl")
    lines = [ln for ln in raw_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return 0, [f"{label}:jsonl_empty"]
    seen_kinds: set[str] = set()
    for idx, line in enumerate(lines):
        try:
            doc = json.loads(line)
        except ValueError:
            violations += 1
            failures.append(f"{label}:jsonl_invalid_json_line_{idx}")
            continue
        kind = str(doc.get("kind", ""))
        if kind not in {"events", "heartbeat", "inventory"}:
            violations += 1
            failures.append(f"{label}:jsonl_unknown_kind_{kind}")
            continue
        seen_kinds.add(kind)
        errs = validate_document(kind, doc, reporting_mode="metadata_only")
        if errs:
            violations += len(errs)
            failures.append(f"{label}:jsonl_schema_violation_{kind}")
    for required in ("events", "heartbeat", "inventory"):
        if required not in seen_kinds:
            failures.append(f"{label}:jsonl_missing_{required}")
    return violations, failures


def _run_python_adapter_probe(*, mode: str, extra_env: dict[str, str]) -> tuple[int, list[str]]:
    script = """
import asyncio, json, os, socket, urllib.parse
from e2e.python_fastapi.app import create_app
from zasp_firewall.runtime import get_runtime

block_net = os.environ.get("ZASP_TEST_BLOCK_NET") == "1"
outbound = 0
if block_net:
    orig_connect = socket.socket.connect
    def _blocked(self, address):
        global outbound
        outbound += 1
        raise OSError("outbound disabled")
    socket.socket.connect = _blocked

app = create_app()
rt = get_runtime()
rt.stop_reporter(flush=False)
rt.reload_env_config()
rt.drain_event_batch(100)

async def req(method, path, qs="", body=None):
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    headers = [(b"host", b"testserver")]
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "http", "path": path,
        "raw_path": path.encode("ascii"), "query_string": qs.encode("ascii"),
        "headers": headers, "client": ("127.0.0.1", 50000),
    }
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}
    status = 500
    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
    await app(scope, receive, send)
    return status

async def run():
    st_atk = await req("GET", "/users/search", urllib.parse.urlencode({"name": "' OR '1'='1"}))
    st_ok = await req("GET", "/users/safe", urllib.parse.urlencode({"name": "alice"}))
    rt.record_model_call("openai", "gpt-4o-mini")
    rt.record_mcp_server("github-mcp", transport="stdio", tools=["list_issues"])
    ev_ok = rt.flush_reporter()
    hb_ok = rt.flush_heartbeat()
    inv_ok = rt.flush_inventory()
    print(json.dumps({
        "st_atk": st_atk, "st_ok": st_ok,
        "ev_ok": ev_ok, "hb_ok": hb_ok, "inv_ok": inv_ok,
        "outbound": outbound,
    }))

asyncio.run(run())
"""
    env = dict(os.environ)
    for k in ("ZASP_URL", "ZASP_TOKEN", "ZASP_FIREWALL_LOG_FILE", "ZASP_FIREWALL_POLICY_FILE"):
        env.pop(k, None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env.update(extra_env)

    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return 1, [f"py_{mode}:no_output_rc_{proc.returncode}"]
    data = json.loads(lines[-1])
    failures: list[str] = []
    if data.get("st_atk") != 403:
        failures.append(f"py_{mode}:attack_status_{data.get('st_atk')}")
    if data.get("st_ok") != 200:
        failures.append(f"py_{mode}:benign_status_{data.get('st_ok')}")
    if not (data.get("ev_ok") and data.get("hb_ok") and data.get("inv_ok")):
        failures.append(f"py_{mode}:flush_failed")
    return int(data.get("outbound", 0)), failures


def _run_node_adapter_probe(
    *,
    mode: str,
    extra_env: dict[str, str],
    use_outbound_guard: bool,
) -> tuple[int, list[str]]:
    register_path = (REPO_ROOT / "packages" / "node" / "dist" / "register.js").resolve()
    guard_path = (REPO_ROOT / "e2e" / "standalone" / "node_outbound_guard.mjs").resolve()
    app_path = (REPO_ROOT / "e2e" / "node_express" / "app.mjs").resolve()

    env = dict(os.environ)
    for k in ("ZASP_URL", "ZASP_TOKEN", "ZASP_FIREWALL_LOG_FILE", "ZASP_FIREWALL_POLICY_FILE"):
        env.pop(k, None)
    env["PORT"] = "0"
    env.update(extra_env)

    cmd = ["node", "--import", register_path.as_uri()]
    if use_outbound_guard:
        cmd.extend(["--import", guard_path.as_uri()])
    cmd.append(str(app_path))

    child = subprocess.Popen(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    failures: list[str] = []
    try:
        port: int | None = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and child.stdout is not None:
            line = child.stdout.readline()
            if not line:
                break
            m = re.search(r"LISTENING:(\d+)", line)
            if m:
                port = int(m.group(1))
                break
        if port is None:
            return (1 if use_outbound_guard else 0), [f"node_{mode}:startup_failed"]

        base = f"http://127.0.0.1:{port}"
        qs = urllib.parse.urlencode({"name": "' OR '1'='1"})
        st_atk, _ = _http_call(f"{base}/users/search?{qs}")
        st_ok, _ = _http_call(f"{base}/users/safe?name=alice")
        st_ai, _ = _http_call(
            f"{base}/ai/chat",
            method="POST",
            json_body={"prompt": "hello world", "provider": "openai", "model": "gpt-4o-mini"},
        )
        st_flush, flush_body = _http_call(f"{base}/__test/flush?heartbeat=1", method="POST")

        if st_atk != 403:
            failures.append(f"node_{mode}:attack_status_{st_atk}")
        if st_ok != 200:
            failures.append(f"node_{mode}:benign_status_{st_ok}")
        if st_ai != 200:
            failures.append(f"node_{mode}:ai_status_{st_ai}")
        if st_flush != 200:
            failures.append(f"node_{mode}:flush_status_{st_flush}")
        else:
            parsed = json.loads(flush_body or "{}")
            if not parsed.get("hbSent"):
                failures.append(f"node_{mode}:heartbeat_flush_failed_{flush_body}")
    finally:
        child.terminate()
        try:
            _, stderr_text = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            _, stderr_text = child.communicate(timeout=5)

    outbound = 0
    if use_outbound_guard:
        matches = re.findall(r"OUTBOUND_COUNT:(\d+)", stderr_text)
        outbound = (
            int(matches[-1]) if matches else len(re.findall(r"OUTBOUND_BLOCKED:", stderr_text))
        )
    return outbound, failures


def run_exporter_probes() -> tuple[int, int, list[str]]:
    """Run identical E2E workloads across HTTP and JSONL exporter adapters in Python & Node."""
    outbound_without_token = 0
    schema_violations = 0
    failures: list[str] = []

    # 1. FirewallHttpExporter against live MockZaspServer (Python + Node)
    token = "zasp_sensor_v1.g6_exporter_token"
    with MockZaspServer(valid_tokens={token}) as srv:
        _, py_http_fail = _run_python_adapter_probe(
            mode="http",
            extra_env={"ZASP_URL": srv.url, "ZASP_TOKEN": token},
        )
        failures.extend(py_http_fail)

        _, node_http_fail = _run_node_adapter_probe(
            mode="http",
            extra_env={"ZASP_URL": srv.url, "ZASP_TOKEN": token},
            use_outbound_guard=False,
        )
        failures.extend(node_http_fail)

        state = srv.state
        if len(state.events) < 2:
            failures.append(f"http_adapter:expected_2_events_got_{len(state.events)}")
        if len(state.heartbeats) < 2:
            failures.append(f"http_adapter:expected_2_heartbeats_got_{len(state.heartbeats)}")
        if len(state.inventories) < 2:
            failures.append(f"http_adapter:expected_2_inventories_got_{len(state.inventories)}")
        if state.canary_hits:
            failures.append(f"http_adapter:canary_hits_{len(state.canary_hits)}")
        schema_violations += len(state.schema_violations)
        if state.schema_violations:
            failures.append("http_adapter:schema_violations")

        hb_langs = {hb.get("agent", {}).get("language") for hb in state.heartbeats}
        for lang in ("python", "node"):
            if lang not in hb_langs:
                failures.append(f"http_adapter:missing_heartbeat_{lang}")
        for hb in state.heartbeats:
            errs = validate_document("heartbeat", hb)
            if errs:
                schema_violations += len(errs)
                failures.append("http_adapter:invalid_heartbeat_schema")
            if not hb.get("hooks"):
                failures.append("http_adapter:heartbeat_missing_hooks")
        for inv in state.inventories:
            errs = validate_document("inventory", inv)
            if errs:
                schema_violations += len(errs)
                failures.append("http_adapter:invalid_inventory_schema")
            if not inv.get("models"):
                failures.append("http_adapter:inventory_missing_models")

    # 2. JsonlFileExporter offline (zero outbound network) in Python + Node
    with tempfile.TemporaryDirectory() as tmpdir:
        py_jsonl = Path(tmpdir) / "py.jsonl"
        node_jsonl = Path(tmpdir) / "node.jsonl"

        py_out, py_file_fail = _run_python_adapter_probe(
            mode="jsonl",
            extra_env={
                "ZASP_FIREWALL_LOG_FILE": str(py_jsonl),
                "ZASP_TEST_BLOCK_NET": "1",
            },
        )
        outbound_without_token += py_out
        failures.extend(py_file_fail)
        v_py, f_py = _validate_jsonl_file(py_jsonl, label="py_jsonl")
        schema_violations += v_py
        failures.extend(f_py)

        node_out, node_file_fail = _run_node_adapter_probe(
            mode="jsonl",
            extra_env={"ZASP_FIREWALL_LOG_FILE": str(node_jsonl)},
            use_outbound_guard=True,
        )
        outbound_without_token += node_out
        failures.extend(node_file_fail)
        v_node, f_node = _validate_jsonl_file(node_jsonl, label="node_jsonl")
        schema_violations += v_node
        failures.extend(f_node)

    return outbound_without_token, schema_violations, failures
