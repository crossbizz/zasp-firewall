"""Integration tests for Task 8.3: blocked users, IP/CIDR ranges, and bot lists in Python."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
from flask import Flask
from flask import request as flask_request
from spec.validator import validate_document

from zasp_firewall import ZaspASGIFirewallMiddleware, set_user
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.policy_watcher import PolicyWatcher
from zasp_firewall.runtime import get_runtime

POLICY_TOML = """
[firewall]
mode = "block"

[ingress]
blocked_users = ["user_banned_1"]
blocked_ips = [
    "198.51.100.42",
    "203.0.113.0/24",
    "2001:db8:bad::/48",
]
blocked_bots = ["sqlmap", "nikto", "acunetix"]
trusted_proxies = ["127.0.0.1/32", "::1/128"]
"""


def _build_fastapi_client() -> tuple[TestClient, dict[str, int]]:
    calls = {"count": 0}
    app = FastAPI()
    app.add_middleware(ZaspASGIFirewallMiddleware)

    @app.get("/api/orders")
    async def list_orders(user: str | None = None) -> dict[str, object]:
        if user:
            set_user(user)
        calls["count"] += 1
        return {"ok": True, "user": user}

    return TestClient(app), calls


def test_fastapi_blocks_ip_cidr_ipv6_bot_and_user_and_emits_schema_valid_events() -> None:
    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.drain_event_batch(500)
    rt.apply_policy_toml(POLICY_TOML, source="test")
    assert rt.has_ingress_rules is True

    client, calls = _build_fastapi_client()
    try:
        # Exact IPv4 blocked; adjacent IPv4 allowed.
        r_exact = client.get("/api/orders", headers={"X-Forwarded-For": "198.51.100.42"})
        assert r_exact.status_code == 403
        assert r_exact.json()["error"] == "request_blocked"
        assert "blocked_ip" not in r_exact.text
        assert calls["count"] == 0

        r_adj = client.get("/api/orders", headers={"X-Forwarded-For": "198.51.100.43"})
        assert r_adj.status_code == 200
        assert calls["count"] == 1

        # IPv4 CIDR blocked; adjacent subnet allowed.
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "203.0.113.77"}).status_code
            == 403
        )
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "203.0.114.1"}).status_code == 200
        )

        # IPv6 CIDR blocked; adjacent IPv6 allowed.
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "2001:db8:bad:1::5"}).status_code
            == 403
        )
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "2001:db8:bae::5"}).status_code
            == 200
        )

        # Blocked bot UA (case-insensitive) blocked; normal browser & curl allowed.
        r_bot = client.get(
            "/api/orders",
            headers={"X-Forwarded-For": "198.51.100.1", "User-Agent": "SqlMap/1.7.9"},
        )
        assert r_bot.status_code == 403
        assert (
            client.get(
                "/api/orders",
                headers={
                    "X-Forwarded-For": "198.51.100.1",
                    "User-Agent": "Mozilla/5.0 Chrome/131.0.0.0",
                },
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/orders",
                headers={"X-Forwarded-For": "198.51.100.1", "User-Agent": "curl/8.7.1"},
            ).status_code
            == 200
        )

        # Blocked user via set_user mid-request -> 403 before handler completes.
        before = calls["count"]
        r_user_blocked = client.get(
            "/api/orders?user=user_banned_1",
            headers={"X-Forwarded-For": "198.51.100.1"},
        )
        assert r_user_blocked.status_code == 403
        assert calls["count"] == before

        r_user_ok = client.get(
            "/api/orders?user=user_good_1",
            headers={"X-Forwarded-For": "198.51.100.1"},
        )
        assert r_user_ok.status_code == 200
        assert calls["count"] == before + 1

        # Verify emitted events conform strictly to spec/events.v1.schema.json (metadata_only).
        batch = rt.drain_event_batch(100)
        assert validate_document("events", batch, reporting_mode="metadata_only") == []
        rule_ids = {ev["rule_id"] for ev in batch["events"]}
        assert {"ingress.blocked_ip", "ingress.blocked_bot", "ingress.blocked_user"} <= rule_ids
    finally:
        rt.reload_env_config()


def test_flask_wsgi_enforces_ingress_blocks_and_fails_open() -> None:
    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.apply_policy_toml(POLICY_TOML, source="test-flask")

    import flask

    from zasp_firewall.hooks.flask_hook import hook_flask_module

    hook_flask_module(flask)
    app = Flask(__name__)

    @app.get("/items")
    def items() -> dict[str, object]:
        uid = flask_request.args.get("user")
        if uid:
            set_user(uid)
        return {"ok": True}

    client = app.test_client()
    try:
        assert client.get("/items", environ_base={"REMOTE_ADDR": "203.0.113.10"}).status_code == 403
        assert client.get("/items", environ_base={"REMOTE_ADDR": "198.51.100.9"}).status_code == 200
        assert (
            client.get(
                "/items",
                environ_base={"REMOTE_ADDR": "198.51.100.9"},
                headers={"User-Agent": "Nikto/2.5"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/items?user=user_banned_1",
                environ_base={"REMOTE_ADDR": "198.51.100.9"},
            ).status_code
            == 403
        )

        # Fail-open under fault injection.
        def _boom() -> None:
            raise RuntimeError("synthetic python ingress fault")

        set_fault_injector(_boom)
        try:
            resp = client.get("/items", environ_base={"REMOTE_ADDR": "203.0.113.10"})
            assert resp.status_code == 200
        finally:
            set_fault_injector(None)
            rt.reset_circuit_breaker()
    finally:
        rt.reload_env_config()


def test_django_middleware_enforces_ingress_blocks() -> None:
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            DEBUG=True,
            SECRET_KEY="test-ingress-secret",
            ROOT_URLCONF=__name__,
            ALLOWED_HOSTS=["*"],
            MIDDLEWARE=[],
        )
        django.setup()

    from django.http import JsonResponse
    from django.test import RequestFactory

    from zasp_firewall.middleware.django import ZaspDjangoFirewallMiddleware

    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.apply_policy_toml(POLICY_TOML, source="test-django")

    def view(req: object) -> JsonResponse:
        uid = getattr(req, "GET", {}).get("user")
        if uid:
            set_user(uid)
        return JsonResponse({"ok": True})

    mw = ZaspDjangoFirewallMiddleware(view)
    rf = RequestFactory()
    try:
        r_ip = mw(rf.get("/dj", REMOTE_ADDR="203.0.113.5"))
        assert r_ip.status_code == 403

        r_bot = mw(rf.get("/dj", REMOTE_ADDR="198.51.100.5", HTTP_USER_AGENT="Acunetix/14"))
        assert r_bot.status_code == 403

        r_user = mw(rf.get("/dj?user=user_banned_1", REMOTE_ADDR="198.51.100.5"))
        assert r_user.status_code == 403

        r_ok = mw(
            rf.get(
                "/dj?user=user_ok",
                REMOTE_ADDR="198.51.100.5",
                HTTP_USER_AGENT="Mozilla/5.0",
            )
        )
        assert r_ok.status_code == 200
    finally:
        rt.reload_env_config()


def test_live_policy_file_reload_updates_blocked_lists_without_restart(tmp_path: Path) -> None:
    policy_file = tmp_path / "zasp-firewall.toml"
    policy_file.write_text(
        '[firewall]\nmode = "block"\n[ingress]\nblocked_ips = ["203.0.113.10"]\n',
        encoding="utf-8",
    )

    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.try_apply_policy_toml(policy_file.read_text(encoding="utf-8"), source=f"file:{policy_file}")

    watcher = PolicyWatcher(rt, policy_file, poll_interval_s=0.05)
    watcher.start()
    client, _ = _build_fastapi_client()
    try:
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "203.0.113.10"}).status_code
            == 403
        )
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "198.51.100.99"}).status_code
            == 200
        )

        # Update policy file on disk without restarting app.
        policy_file.write_text(
            '[firewall]\nmode = "block"\n[ingress]\n'
            'blocked_ips = ["198.51.100.99"]\n'
            'blocked_bots = ["badcrawler"]\n'
            'blocked_users = ["user_live_banned"]\n',
            encoding="utf-8",
        )
        deadline = time.monotonic() + 3.0
        reloaded = False
        while time.monotonic() < deadline:
            r1 = client.get("/api/orders", headers={"X-Forwarded-For": "198.51.100.99"})
            if r1.status_code == 403:
                reloaded = True
                break
            time.sleep(0.05)

        assert reloaded, "live policy reload did not apply updated blocked_ips"
        assert (
            client.get("/api/orders", headers={"X-Forwarded-For": "203.0.113.10"}).status_code
            == 200
        )
        assert (
            client.get(
                "/api/orders",
                headers={"X-Forwarded-For": "203.0.113.10", "User-Agent": "BadCrawler/1.0"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/orders?user=user_live_banned",
                headers={"X-Forwarded-For": "203.0.113.10"},
            ).status_code
            == 403
        )
    finally:
        watcher.stop()
        rt.reload_env_config()
