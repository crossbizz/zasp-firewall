"""Smoke tests for the zasp_firewall Python package and native _core binding."""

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
    assert zasp_firewall.__version__ == "0.1.0"


def test_firewall_blocked_error_fields() -> None:
    err = zasp_firewall.FirewallBlockedError(rule_id="sql_injection", request_id="req_123")
    assert err.rule_id == "sql_injection"
    assert err.request_id == "req_123"


def test_native_core_binding_stub() -> None:
    assert _core.core_version() == zasp_firewall.__version__
    action, rule = _core.check_stub(["' OR 1=1"], "sql", "SELECT 1", "postgres")
    assert action == "allow"
    assert rule is None
