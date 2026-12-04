"""Smoke tests for the zasp_firewall Python package and native _core binding."""

import json

import zasp_firewall
from zasp_firewall import _core


def test_protect_is_idempotent() -> None:
    zasp_firewall.protect()
    zasp_firewall.protect()


def test_public_api_exports_exist() -> None:
    zasp_firewall.set_user("usr_1", role="guest")
    zasp_firewall.set_agent("agent_1")
    zasp_firewall.set_tenant("tenant_1")
    zasp_firewall.on_block(lambda req: req)
    zasp_firewall.on_block(None)
    assert zasp_firewall.__version__ == "0.1.0"


def test_firewall_blocked_error_fields() -> None:
    err = zasp_firewall.FirewallBlockedError(rule_id="sql_injection", request_id="req_123")
    assert err.rule_id == "sql_injection"
    assert err.request_id == "req_123"


def test_native_core_engine_binding() -> None:
    assert _core.core_version() == zasp_firewall.__version__
    engine = _core.Engine()

    action, rule, redacted = engine.check_raw(
        ["' OR '1'='1"],
        "sql",
        "SELECT * FROM users WHERE username = '' OR '1'='1'",
        "postgres",
    )
    assert action == "block"
    assert rule == "sql_injection"
    assert redacted is None
    assert engine.buffered_events() == 1

    batch = json.loads(engine.drain_event_batch_json("inst-py-smoke", 10))
    assert batch["schema"] == "zasp.firewall.events/v1"
    assert len(batch["events"]) == 1
    assert batch["events"][0]["rule_id"] == "sql_injection"
    assert "evidence" not in batch["events"][0]

    benign_action, benign_rule, _ = engine.check_raw(
        ["O'Brien"],
        "sql",
        "SELECT * FROM users WHERE name = 'O''Brien'",
        "postgres",
    )
    assert benign_action == "allow"
    assert benign_rule is None
