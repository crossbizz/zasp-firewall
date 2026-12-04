"""Integration tests for Flask and Django middleware hooks."""

from __future__ import annotations

import sqlite3
from typing import Any

import django
import flask
from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.test import Client
from django.urls import path

import zasp_firewall
from zasp_firewall.fail_open import set_fault_injector


def _make_flask_app() -> flask.Flask:
    app = flask.Flask(__name__)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("INSERT INTO items (name) VALUES ('widget'), ('O''Brien')")
    db.commit()

    @app.route("/items")
    def search_items() -> Any:
        q = flask.request.args.get("q", "")
        cur = db.cursor()
        cur.execute(f"SELECT id, name FROM items WHERE name = '{q}'")
        return flask.jsonify({"rows": cur.fetchall()})

    @app.route("/items/safe")
    def safe_items() -> Any:
        q = flask.request.args.get("q", "")
        cur = db.cursor()
        cur.execute("SELECT id, name FROM items WHERE name = ?", (q,))
        return flask.jsonify({"rows": cur.fetchall()})

    return app


def test_flask_middleware_blocks_attack_with_403_without_leaking_rule() -> None:
    zasp_firewall.protect()
    app = _make_flask_app()
    client = app.test_client()

    res = client.get("/items", query_string={"q": "' OR '1'='1"})
    assert res.status_code == 403
    body = res.get_json()
    assert body["error"] == "request_blocked"
    assert body["request_id"].startswith("req_")
    assert "sql_injection" not in res.get_data(as_text=True)


def test_flask_middleware_allows_benign_and_fails_open_on_error() -> None:
    zasp_firewall.protect()
    app = _make_flask_app()
    client = app.test_client()

    ok = client.get("/items/safe", query_string={"q": "O'Brien"})
    assert ok.status_code == 200
    assert ok.get_json()["rows"] == [[2, "O'Brien"]]

    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("flask boom")))
    try:
        fail_open = client.get("/items", query_string={"q": "' OR '1'='1"})
        assert fail_open.status_code == 200
    finally:
        set_fault_injector(None)


# --- Django test app setup ---
_DJANGO_DB: sqlite3.Connection | None = None


def _get_django_db() -> sqlite3.Connection:
    global _DJANGO_DB
    if _DJANGO_DB is None:
        _DJANGO_DB = sqlite3.connect(":memory:", check_same_thread=False)
        _DJANGO_DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        _DJANGO_DB.execute("INSERT INTO users (name) VALUES ('alice'), ('O''Brien')")
        _DJANGO_DB.commit()
    return _DJANGO_DB


def _django_vuln_view(request: HttpRequest) -> JsonResponse:
    q = request.GET.get("q", "")
    cur = _get_django_db().cursor()
    cur.execute(f"SELECT id, name FROM users WHERE name = '{q}'")
    return JsonResponse({"rows": cur.fetchall()})


def _django_safe_view(request: HttpRequest) -> JsonResponse:
    q = request.GET.get("q", "")
    cur = _get_django_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = ?", (q,))
    return JsonResponse({"rows": cur.fetchall()})


urlpatterns = [
    path("dj/users", _django_vuln_view),
    path("dj/users/safe", _django_safe_view),
]


def _ensure_django_configured() -> None:
    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="zasp-test-secret-key",
            ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"],
            ROOT_URLCONF=__name__,
            MIDDLEWARE=[],
        )
        django.setup()


def test_django_middleware_blocks_attack_with_403_without_leaking_rule() -> None:
    zasp_firewall.protect()
    _ensure_django_configured()
    client = Client()

    res = client.get("/dj/users", {"q": "' OR '1'='1"})
    assert res.status_code == 403
    body = res.json()
    assert body["error"] == "request_blocked"
    assert body["request_id"].startswith("req_")
    assert "sql_injection" not in res.content.decode("utf-8")


def test_django_middleware_allows_benign_and_fails_open_on_error() -> None:
    zasp_firewall.protect()
    _ensure_django_configured()
    client = Client()

    ok = client.get("/dj/users/safe", {"q": "O'Brien"})
    assert ok.status_code == 200
    assert ok.json()["rows"] == [[2, "O'Brien"]]

    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("django boom")))
    try:
        fail_open = client.get("/dj/users", {"q": "' OR '1'='1"})
        assert fail_open.status_code == 200
    finally:
        set_fault_injector(None)
