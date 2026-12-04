"""Concurrent-load and multi-framework tests for Task 8.4: route rate limiting in Python."""

from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
from fastapi import FastAPI, Query
from flask import Flask
from flask import request as flask_request
from spec.validator import validate_document

from zasp_firewall import ZaspASGIFirewallMiddleware, protect, set_user
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime

RATE_LIMIT_TOML = """
[firewall]
mode = "block"

[ingress]
trusted_proxies = ["127.0.0.1/32", "::1/128"]

[[rate_limits]]
route = "/api/login"
method = "POST"
key = "ip"
max_requests = 100
window_secs = 60

[[rate_limits]]
route = "/api/orders/*"
method = "GET"
key = "user"
max_requests = 20
window_secs = 60
"""

WINDOW_RESET_TOML = """
[firewall]
mode = "block"

[[rate_limits]]
route = "/api/reset-test"
method = "GET"
key = "ip"
max_requests = 3
window_secs = 1
"""


def _build_flask_app() -> Flask:
    protect()
    app = Flask(__name__)

    @app.post("/api/login")
    def login() -> dict[str, object]:
        return {"ok": True}

    @app.get("/api/orders/<order_id>")
    def get_order(order_id: str) -> dict[str, object]:
        uid = flask_request.args.get("user")
        if uid:
            set_user(uid)
        return {"ok": True, "order_id": order_id}

    @app.get("/api/reset-test")
    def reset_test() -> dict[str, object]:
        return {"ok": True}

    return app


def _build_fastapi_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(ZaspASGIFirewallMiddleware)

    @app.post("/api/login")
    async def login() -> dict[str, object]:
        return {"ok": True}

    @app.get("/api/orders/{order_id}")
    async def get_order(order_id: str, user: str | None = Query(default=None)) -> dict[str, object]:
        if user:
            set_user(user)
        return {"ok": True, "order_id": order_id}

    return app


def test_flask_concurrent_ip_and_user_rate_limit_accuracy_within_5_percent() -> None:
    app = _build_flask_app()
    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.drain_event_batch(500)
    rt.apply_policy_toml(RATE_LIMIT_TOML, source="test-rl-flask")
    assert rt.has_rate_limits is True

    canary = "CANARY_SECRET_RL_TOKEN_84"
    try:
        # Fire 200 concurrent requests across 16 threads from the same IP.
        def _send_login(_idx: int) -> tuple[int, str | None, dict[str, object]]:
            with app.test_client() as client:
                resp = client.post(
                    "/api/login",
                    json={"password": canary},
                    environ_base={"REMOTE_ADDR": "198.51.100.10"},
                )
                return resp.status_code, resp.headers.get("Retry-After"), resp.get_json()

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(_send_login, range(200)))

        allowed = [r for r in results if r[0] == 200]
        blocked = [r for r in results if r[0] == 429]
        assert len(allowed) + len(blocked) == 200
        # Task 8.4 acceptance: strictly within 5% of max_requests=100 (atomic core gives exact 100).
        assert 95 <= len(allowed) <= 105
        assert len(allowed) == 100
        assert len(blocked) == 100

        # Validate 429 response body & headers (no rule_id leakage).
        sample_status, retry_after, body = blocked[0]
        assert sample_status == 429
        assert retry_after is not None and int(retry_after) >= 1
        assert body["error"] == "rate_limited"
        assert "request_id" in body
        assert "ingress.rate_limit" not in str(body)

        # A DIFFERENT IP on the same route is completely unaffected.
        with app.test_client() as client:
            other_ip = client.post(
                "/api/login",
                environ_base={"REMOTE_ADDR": "198.51.100.11"},
            )
            assert other_ip.status_code == 200

        # Concurrent per-user burst on wildcard route GET /api/orders/*.
        def _send_order(idx: int) -> int:
            with app.test_client() as client:
                resp = client.get(
                    f"/api/orders/{idx}?user=user_alpha",
                    environ_base={"REMOTE_ADDR": "198.51.100.20"},
                )
                return resp.status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            user_statuses = list(pool.map(_send_order, range(40)))
        assert user_statuses.count(200) == 20
        assert user_statuses.count(429) == 20

        # Different user on same wildcard route gets full quota.
        with app.test_client() as client:
            other_user = client.get(
                "/api/orders/999?user=user_beta",
                environ_base={"REMOTE_ADDR": "198.51.100.20"},
            )
            assert other_user.status_code == 200

        # Drained events are schema-valid, metadata_only, and never leak payload canary.
        batch = rt.drain_event_batch(500)
        validate_document("events", batch)
        rl_events = [e for e in batch["events"] if e.get("rule_id") == "ingress.rate_limit"]
        assert len(rl_events) >= 1
        assert all(e.get("category") == "ingress" for e in rl_events)
        assert canary not in str(batch)
    finally:
        rt.drain_event_batch(1000)
        rt.reload_env_config()


def test_fastapi_async_concurrent_burst_ip_and_user() -> None:
    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.apply_policy_toml(RATE_LIMIT_TOML, source="test-rl-fastapi")

    app = _build_fastapi_app()

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 200 concurrent async POST /api/login from trusted-proxy XFF IP.
            resps = await asyncio.gather(
                *[
                    client.post("/api/login", headers={"X-Forwarded-For": "203.0.113.50"})
                    for _ in range(200)
                ]
            )
            statuses = [r.status_code for r in resps]
            assert statuses.count(200) == 100
            assert statuses.count(429) == 100

            sample_429 = next(r for r in resps if r.status_code == 429)
            assert int(sample_429.headers["retry-after"]) >= 1
            assert sample_429.json()["error"] == "rate_limited"

            # Different XFF IP is unaffected.
            other = await client.post("/api/login", headers={"X-Forwarded-For": "203.0.113.51"})
            assert other.status_code == 200

            # Concurrent async per-user burst on GET /api/orders/*.
            user_resps = await asyncio.gather(
                *[
                    client.get(
                        f"/api/orders/{i}?user=alice",
                        headers={"X-Forwarded-For": "203.0.113.52"},
                    )
                    for i in range(40)
                ]
            )
            user_codes = [r.status_code for r in user_resps]
            assert user_codes.count(200) == 20
            assert user_codes.count(429) == 20

            other_user = await client.get(
                "/api/orders/7?user=bob",
                headers={"X-Forwarded-For": "203.0.113.52"},
            )
            assert other_user.status_code == 200

    try:
        asyncio.run(_run())
    finally:
        rt.drain_event_batch(1000)
        rt.reload_env_config()


def test_django_middleware_rate_limit_returns_429_with_retry_after() -> None:
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            DEBUG=True,
            SECRET_KEY="test-rl-secret",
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
    rt.apply_policy_toml(WINDOW_RESET_TOML, source="test-rl-django")

    def view(_req: object) -> JsonResponse:
        return JsonResponse({"ok": True})

    mw = ZaspDjangoFirewallMiddleware(view)
    rf = RequestFactory()
    try:
        codes = [
            mw(rf.get("/api/reset-test", REMOTE_ADDR="198.51.100.77")).status_code for _ in range(4)
        ]
        assert codes == [200, 200, 200, 429]
        blocked = mw(rf.get("/api/reset-test", REMOTE_ADDR="198.51.100.77"))
        assert blocked.status_code == 429
        assert int(blocked["Retry-After"]) >= 1
    finally:
        rt.drain_event_batch(1000)
        rt.reload_env_config()


def test_window_reset_and_fail_open_under_fault_injection() -> None:
    app = _build_flask_app()
    rt = get_runtime()
    rt.reload_env_config()
    rt.reset_circuit_breaker()
    rt.apply_policy_toml(WINDOW_RESET_TOML, source="test-rl-window")

    try:
        with app.test_client() as client:
            for _ in range(3):
                assert (
                    client.get(
                        "/api/reset-test", environ_base={"REMOTE_ADDR": "198.51.100.88"}
                    ).status_code
                    == 200
                )
            assert (
                client.get(
                    "/api/reset-test", environ_base={"REMOTE_ADDR": "198.51.100.88"}
                ).status_code
                == 429
            )

            # Fault injection must fail open even when rate limit is exhausted.
            def _boom() -> None:
                raise RuntimeError("synthetic rate-limit fault")

            before_errs = rt.internal_errors
            set_fault_injector(_boom)
            try:
                resp = client.get("/api/reset-test", environ_base={"REMOTE_ADDR": "198.51.100.88"})
                assert resp.status_code == 200
                assert rt.internal_errors > before_errs
            finally:
                set_fault_injector(None)
                rt.reset_circuit_breaker()

            # Advancing past the 1s window resets the quota cleanly.
            time.sleep(1.15)
            after_reset = client.get(
                "/api/reset-test", environ_base={"REMOTE_ADDR": "198.51.100.88"}
            )
            assert after_reset.status_code == 200
    finally:
        rt.drain_event_batch(1000)
        rt.reload_env_config()
