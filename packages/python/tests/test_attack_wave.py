"""Task 8.5 tests: attack-wave detection (monitor by default, opt-in block, 1 event per wave)."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from zasp_firewall import protect
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime


@pytest.fixture(autouse=True)
def _reset_runtime(monkeypatch: Any) -> Any:
    yield
    monkeypatch.undo()
    set_fault_injector(None)
    rt = get_runtime()
    rt.stop_reporter(flush=False)
    rt.stop_policy_watcher()
    rt.reset_circuit_breaker()
    rt.reload_env_config()
    rt.drain_event_batch(1000)


def _make_app() -> tuple[FastAPI, sqlite3.Connection]:
    protect()
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")
    conn.commit()

    app = FastAPI()

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/users")
    async def users(name: str = "") -> dict[str, Any]:
        rows = conn.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
        return {"rows": rows}

    return app, conn


def test_attack_wave_default_monitor_emits_single_event_and_does_not_block_benign() -> None:
    app, conn = _make_app()
    rt = get_runtime()
    rt.reload_env_config()
    rt.drain_event_batch(1000)

    try:
        client = TestClient(app, client=("203.0.113.21", 50000))
        # Send 15 SQLi attacks from the same client IP.
        for _ in range(15):
            resp = client.get("/users", params={"name": "' OR '1'='1"})
            assert resp.status_code == 403

        # Default attack_wave mode is `monitor`, so subsequent benign requests STILL return 200!
        benign = client.get("/health")
        assert benign.status_code == 200
        assert benign.json() == {"status": "ok"}

        batch = rt.drain_event_batch(100)
        events = batch["events"]
        sqli_events = [e for e in events if e["rule_id"] == "sql_injection"]
        wave_events = [e for e in events if e["rule_id"] == "ingress.attack_wave"]
        assert len(sqli_events) == 15
        assert len(wave_events) == 1, f"expected exactly 1 wave event, got {len(wave_events)}"
        assert wave_events[0]["action"] == "monitor"
        assert wave_events[0]["category"] == "ingress"
        assert wave_events[0]["wave"]["detections"] == 5
        assert "sql_injection" in wave_events[0]["wave"]["rules"]
    finally:
        conn.close()


def test_attack_wave_opt_in_block_mode_blocks_subsequent_requests_and_expires_after_cooldown() -> (
    None
):
    app, conn = _make_app()
    rt = get_runtime()
    rt.apply_policy_toml(
        """
[firewall]
mode = "block"

[attack_wave]
enabled = true
mode = "block"
threshold = 4
window_secs = 60
cooldown_secs = 1
""",
        source="test:attack_wave_block",
    )
    rt.drain_event_batch(1000)

    try:
        attacker = TestClient(app, client=("198.51.100.44", 51000))
        bystander = TestClient(app, client=("198.51.100.99", 51001))

        # 4 attacks trigger the wave (and 2 more during the wave do NOT duplicate wave events).
        for _ in range(6):
            resp = attacker.get("/users", params={"name": "' OR '1'='1"})
            assert resp.status_code == 403

        # Subsequent benign request from attacker IP during active cooldown returns 403!
        blocked = attacker.get("/health")
        assert blocked.status_code == 403
        body = blocked.json()
        assert body["error"] == "request_blocked"
        assert "attack_wave" not in json.dumps(body)

        # Unrelated client IP still gets 200.
        assert bystander.get("/health").status_code == 200

        # Exactly 1 correlated wave event for wave 1.
        wave1 = [
            e for e in rt.drain_event_batch(100)["events"] if e["rule_id"] == "ingress.attack_wave"
        ]
        assert len(wave1) == 1
        assert wave1[0]["action"] == "block"

        # Wait for 1-second cooldown to expire -> benign allowed again, new burst starts wave #2.
        time.sleep(1.15)
        assert attacker.get("/health").status_code == 200

        for _ in range(4):
            assert attacker.get("/users", params={"name": "' OR '1'='1"}).status_code == 403
        wave2 = [
            e for e in rt.drain_event_batch(100)["events"] if e["rule_id"] == "ingress.attack_wave"
        ]
        assert len(wave2) == 1
    finally:
        conn.close()


def test_attack_wave_ingress_fails_open_under_fault_injection() -> None:
    app, conn = _make_app()
    rt = get_runtime()
    rt.apply_policy_toml(
        """
[firewall]
mode = "block"

[attack_wave]
enabled = true
mode = "block"
threshold = 2
window_secs = 60
cooldown_secs = 60
""",
        source="test:attack_wave_fail_open",
    )
    rt.drain_event_batch(1000)

    try:
        client = TestClient(app, client=("203.0.113.77", 52000))
        for _ in range(2):
            assert client.get("/users", params={"name": "' OR '1'='1"}).status_code == 403
        assert client.get("/health").status_code == 403

        def _boom() -> None:
            raise RuntimeError("injected attack_wave ingress fault")

        set_fault_injector(_boom)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}
    finally:
        set_fault_injector(None)
        conn.close()
