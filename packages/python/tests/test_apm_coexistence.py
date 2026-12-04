"""Coexistence integration tests with OpenTelemetry and Sentry in both load orders (Task 7.4)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _run_py_probe(code: str) -> dict[str, object]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    env.pop("ZASP_URL", None)
    env.pop("ZASP_TOKEN", None)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=20.0,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Coexistence probe failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert lines, f"Expected JSON output from probe, got empty stdout (stderr={proc.stderr})"
    return json.loads(lines[-1])


def _otel_probe_script(load_order: str) -> str:
    return f"""
import json
import sqlite3

def setup_otel():
    from opentelemetry import trace
    from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    SQLite3Instrumentor().instrument()
    return exporter

def setup_zasp():
    import zasp_firewall
    zasp_firewall.protect()

if {load_order!r} == "apm_first":
    exporter = setup_otel()
    setup_zasp()
else:
    setup_zasp()
    exporter = setup_otel()

from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

app = FastAPI()
conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
conn.execute("INSERT INTO users (name) VALUES ('alice')")
conn.commit()

@app.get("/users/search")
def search_users(name: str = ""):
    cur = conn.cursor()
    rows = cur.execute(f"SELECT id, name FROM users WHERE name = '{{name}}'").fetchall()
    return {{"rows": [r[1] for r in rows]}}

FastAPIInstrumentor.instrument_app(app)

client = TestClient(app)
r_ok = client.get("/users/search", params={{"name": "alice"}})
r_atk = client.get("/users/search", params={{"name": "' OR '1'='1"}})
spans = exporter.get_finished_spans()
span_names = [s.name for s in spans]

print(json.dumps({{
    "ok_status": r_ok.status_code,
    "ok_body": r_ok.json(),
    "atk_status": r_atk.status_code,
    "span_count": len(spans),
    "span_names": span_names,
}}))
"""


def _sentry_probe_script(load_order: str) -> str:
    return f"""
import json
import sqlite3

captured_events = []

def setup_sentry():
    import sentry_sdk
    from sentry_sdk.transport import Transport

    class InMemoryTransport(Transport):
        def capture_envelope(self, envelope):
            for item in envelope.items:
                if item.type == "event":
                    raw = item.get_bytes().decode("utf-8", errors="ignore")
                    captured_events.append(json.loads(raw))

    sentry_sdk.init(
        dsn="https://public@example.invalid/1",
        transport=InMemoryTransport(),
        traces_sample_rate=0.0,
        default_integrations=True,
    )
    return sentry_sdk

def setup_zasp():
    import zasp_firewall
    zasp_firewall.protect()

if {load_order!r} == "apm_first":
    sentry_sdk = setup_sentry()
    setup_zasp()
else:
    setup_zasp()
    sentry_sdk = setup_sentry()

from fastapi import FastAPI
from fastapi.testclient import TestClient
from zasp_firewall.fail_open import set_fault_injector

app = FastAPI()
conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
conn.execute("INSERT INTO users (name) VALUES ('alice')")
conn.commit()

@app.get("/users/search")
def search_users(name: str = ""):
    cur = conn.cursor()
    rows = cur.execute(f"SELECT id, name FROM users WHERE name = '{{name}}'").fetchall()
    return {{"rows": [r[1] for r in rows]}}

@app.get("/boom")
def boom():
    raise RuntimeError("expected app error for sentry")

client = TestClient(app, raise_server_exceptions=False)
r_ok = client.get("/users/search", params={{"name": "alice"}})
r_atk = client.get("/users/search", params={{"name": "' OR '1'='1"}})
r_err = client.get("/boom")

def _fault():
    raise RuntimeError("simulated core failure")

set_fault_injector(_fault)
try:
    r_fail_open = client.get("/users/search", params={{"name": "alice"}})
finally:
    set_fault_injector(None)

sentry_sdk.flush(timeout=1.0)
exc_types = [
    v.get("type")
    for ev in captured_events
    for v in (ev.get("exception") or {{}}).get("values") or []
]
print(json.dumps({{
    "ok_status": r_ok.status_code,
    "ok_body": r_ok.json(),
    "atk_status": r_atk.status_code,
    "err_status": r_err.status_code,
    "fail_open_status": r_fail_open.status_code,
    "sentry_event_count": len(captured_events),
    "sentry_exc_types": exc_types,
}}))
"""


def test_opentelemetry_loaded_before_zasp_firewall() -> None:
    res = _run_py_probe(_otel_probe_script("apm_first"))
    assert res["ok_status"] == 200
    assert res["ok_body"] == {"rows": ["alice"]}
    assert res["atk_status"] == 403
    assert int(res["span_count"]) >= 2
    span_names = [str(n) for n in res["span_names"]]
    assert any("GET" in n or "/users/search" in n for n in span_names)
    assert any("SELECT" in n.upper() or "sqlite" in n.lower() for n in span_names)


def test_zasp_firewall_loaded_before_opentelemetry() -> None:
    res = _run_py_probe(_otel_probe_script("zasp_first"))
    assert res["ok_status"] == 200
    assert res["ok_body"] == {"rows": ["alice"]}
    assert res["atk_status"] == 403
    assert int(res["span_count"]) >= 2
    span_names = [str(n) for n in res["span_names"]]
    assert any("GET" in n or "/users/search" in n for n in span_names)
    assert any("SELECT" in n.upper() or "sqlite" in n.lower() for n in span_names)


def test_sentry_loaded_before_zasp_firewall() -> None:
    res = _run_py_probe(_sentry_probe_script("apm_first"))
    assert res["ok_status"] == 200
    assert res["ok_body"] == {"rows": ["alice"]}
    assert res["atk_status"] == 403
    assert res["err_status"] == 500
    assert res["fail_open_status"] == 200
    assert int(res["sentry_event_count"]) >= 1
    assert "RuntimeError" in res["sentry_exc_types"]
    assert "FirewallBlockedError" not in res["sentry_exc_types"]


def test_zasp_firewall_loaded_before_sentry() -> None:
    res = _run_py_probe(_sentry_probe_script("zasp_first"))
    assert res["ok_status"] == 200
    assert res["ok_body"] == {"rows": ["alice"]}
    assert res["atk_status"] == 403
    assert res["err_status"] == 500
    assert res["fail_open_status"] == 200
    assert int(res["sentry_event_count"]) >= 1
    assert "RuntimeError" in res["sentry_exc_types"]
    assert "FirewallBlockedError" not in res["sentry_exc_types"]
