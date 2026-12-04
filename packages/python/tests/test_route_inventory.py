"""Integration tests for observed HTTP route inventory across FastAPI, Flask, and Django."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
from flask import Flask

import zasp_firewall
from zasp_firewall.discovery import DiscoveryTracker
from zasp_firewall.runtime import get_runtime

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.mock_zasp.canary import DEFAULT_CANARIES  # noqa: E402
from tools.mock_zasp.server import MockZaspServer  # noqa: E402


def test_python_route_inventory_fastapi_flask_django_flushes_to_mock_zasp() -> None:
    zasp_firewall.protect()
    runtime = get_runtime()
    runtime.discovery.reset()
    runtime.stop_reporter()

    prompt_canary = DEFAULT_CANARIES["prompt"]
    api_canary = DEFAULT_CANARIES["api_key"]
    ssn_canary = DEFAULT_CANARIES["ssn"]

    # 1. FastAPI app
    fapi = FastAPI()

    @fapi.get("/orders/{order_id}")
    def get_order(order_id: int) -> dict[str, int]:
        return {"order_id": order_id}

    @fapi.post("/orders/search")
    def search_orders() -> dict[str, bool]:
        return {"ok": True}

    @fapi.delete("/users/{user_id}")
    def delete_user(user_id: str) -> dict[str, str]:
        return {"deleted": user_id}

    # 2. Flask app
    flask_app = Flask(__name__)

    @flask_app.route("/flask/invoices/<int:invoice_id>", methods=["GET"])
    def get_invoice(invoice_id: int) -> dict[str, int]:
        return {"invoice_id": invoice_id}

    @flask_app.route("/flask/reports", methods=["POST"])
    def create_report() -> dict[str, bool]:
        return {"ok": True}

    # 3. Django middleware check (synthetic HttpRequest + resolver_match)
    from types import SimpleNamespace

    from zasp_firewall.middleware.django import ZaspDjangoFirewallMiddleware

    django_mw = ZaspDjangoFirewallMiddleware(lambda req: SimpleNamespace(status_code=200))
    django_req = SimpleNamespace(
        method="PATCH",
        path="/django/accounts/12345",
        META={"REMOTE_ADDR": "127.0.0.1", "QUERY_STRING": f"token={api_canary}"},
        GET=SimpleNamespace(lists=lambda: [("token", [api_canary])]),
        content_type="application/json",
        body=json.dumps({"note": prompt_canary}).encode("utf-8"),
        user=None,
        resolver_match=SimpleNamespace(route="django/accounts/<int:account_id>"),
    )

    token = "zasp_live_route_inventory_py_token_123456"
    with MockZaspServer(valid_tokens={token}) as mock_zasp:
        prev_url = os.environ.get("ZASP_URL")
        prev_tok = os.environ.get("ZASP_TOKEN")
        prev_svc = os.environ.get("ZASP_SERVICE")
        try:
            os.environ["ZASP_URL"] = mock_zasp.url
            os.environ["ZASP_TOKEN"] = token
            os.environ["ZASP_SERVICE"] = "orders-api-py"
            runtime.reload_env_config()

            client = TestClient(fapi)
            assert (
                client.get(
                    f"/orders/42?q={prompt_canary}",
                    headers={"Authorization": f"Bearer {api_canary}"},
                ).status_code
                == 200
            )
            assert client.get("/orders/99").status_code == 200
            assert (
                client.post(
                    f"/orders/search?secret={ssn_canary}",
                    json={"query": prompt_canary, "api_key": api_canary},
                    headers={"Authorization": f"Bearer {api_canary}"},
                ).status_code
                == 200
            )
            assert client.delete("/users/550e8400-e29b-41d4-a716-446655440000").status_code == 200
            # Unmatched 404 probe carrying a canary must NOT pollute inventory or leak.
            assert client.get(f"/not-a-route/{prompt_canary}").status_code == 404

            with flask_app.test_client() as fc:
                assert fc.get(f"/flask/invoices/77?secret={api_canary}").status_code == 200
                assert fc.get("/flask/invoices/88").status_code == 200
                assert (
                    fc.post(
                        "/flask/reports",
                        json={"body": prompt_canary},
                        headers={"Authorization": f"Bearer {api_canary}"},
                    ).status_code
                    == 200
                )
                assert fc.get(f"/flask/missing/{prompt_canary}").status_code == 404

            django_mw(django_req)

            flushed = runtime.flush_inventory()
            assert flushed is True
            assert mock_zasp.state.schema_violations == []
            assert mock_zasp.state.canary_hits == []
            assert len(mock_zasp.state.inventories) >= 1

            inv = mock_zasp.state.inventories[-1]
            assert inv["schema"] == "zasp.firewall.inventory/v1"
            assert inv["service"] == "orders-api-py"
            routes = {(r["method"], r["route"]) for r in inv.get("routes", [])}

            assert ("GET", "/orders/{order_id}") in routes
            assert ("POST", "/orders/search") in routes
            assert ("DELETE", "/users/{user_id}") in routes
            assert ("GET", "/flask/invoices/<int:invoice_id>") in routes
            assert ("POST", "/flask/reports") in routes
            assert ("PATCH", "/django/accounts/<int:account_id>") in routes
            # Parameterized hits must deduplicate (no raw /orders/42 or /orders/99 entries).
            assert ("GET", "/orders/42") not in routes
            assert ("GET", "/orders/99") not in routes
            assert not any("not-a-route" in r for _, r in routes)
            assert not any("missing" in r for _, r in routes)

            serialized = json.dumps(inv)
            assert prompt_canary not in serialized
            assert api_canary not in serialized
            assert ssn_canary not in serialized
            assert "Bearer" not in serialized
            assert "secret=" not in serialized
        finally:
            runtime.stop_reporter()
            if prev_url is None:
                os.environ.pop("ZASP_URL", None)
            else:
                os.environ["ZASP_URL"] = prev_url
            if prev_tok is None:
                os.environ.pop("ZASP_TOKEN", None)
            else:
                os.environ["ZASP_TOKEN"] = prev_tok
            if prev_svc is None:
                os.environ.pop("ZASP_SERVICE", None)
            else:
                os.environ["ZASP_SERVICE"] = prev_svc
            runtime.reload_env_config()


def test_python_discovery_route_normalizer_and_bounded_cap() -> None:
    tracker = DiscoveryTracker(max_routes=4)
    tracker.record_route("get", "/orders/42?q=secret#frag")
    tracker.record_route("GET", "/orders/99")
    tracker.record_route("delete", "/users/550e8400-e29b-41d4-a716-446655440000")
    tracker.record_route("post", "/docs/507f1f77bcf86cd799439011/tags")
    tracker.record_route("get", "/alpha")
    tracker.record_route("get", "/beta-over-cap")
    tracker.record_route("get", "/gamma-over-cap")

    routes = tracker.snapshot_routes()
    assert len(routes) == 4
    pairs = {(r["method"], r["route"]) for r in routes}
    assert ("GET", "/orders/:id") in pairs
    assert ("DELETE", "/users/:id") in pairs
    assert ("POST", "/docs/:id/tags") in pairs
    assert ("GET", "/alpha") in pairs
    assert ("GET", "/beta-over-cap") not in pairs
