"""Flask and real Django ORM false-positive test suites under block mode."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from e2e.false_positives.benign_corpus import (
    BENIGN_NAMES,
    BENIGN_RELATIVE_PATHS,
    BENIGN_RICH_TEXTS,
)

urlpatterns: list[Any] = []


def run_flask_suite(conn: sqlite3.Connection, base_dir: Path) -> tuple[int, list[str]]:
    """Run Flask parameterized SQL + file read benign requests under block mode."""
    from flask import Flask, jsonify, request

    app = Flask("zasp_fp_flask")

    @app.get("/flask/search")
    def flask_search() -> Any:
        q = request.args.get("q", "")
        rows = conn.execute(
            "SELECT name FROM authors WHERE name LIKE ? ORDER BY id ASC LIMIT 10",
            (f"%{q}%",),
        ).fetchall()
        return jsonify({"count": len(rows)})

    @app.post("/flask/doc")
    def flask_doc() -> Any:
        data = request.get_json(silent=True) or {}
        rel = str(data.get("file", "readme.txt"))
        text = (base_dir / rel).read_text(encoding="utf-8")
        return jsonify({"len": len(text)})

    client = app.test_client()
    total = 0
    blocks: list[str] = []

    for idx, text in enumerate(BENIGN_RICH_TEXTS[:15]):
        resp = client.get("/flask/search", query_string={"q": text})
        total += 1
        if resp.status_code != 200:
            blocks.append(f"flask:search:{idx}:status_{resp.status_code}")

    for idx, rel in enumerate(BENIGN_RELATIVE_PATHS):
        resp = client.post(
            "/flask/doc",
            json={"file": rel, "note": BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)]},
        )
        total += 1
        if resp.status_code != 200:
            blocks.append(f"flask:doc:{idx}:status_{resp.status_code}")

    return total, blocks


def run_django_orm_suite() -> tuple[int, list[str]]:
    """Run real Django ORM CRUD, joins, Q filters, aggregations & migrations under block mode."""
    import django
    from django.conf import settings
    from django.core.handlers.base import BaseHandler
    from django.db import connection, models
    from django.db.models import Count, Q
    from django.http import JsonResponse
    from django.test import RequestFactory
    from django.urls import clear_url_caches, path

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="zasp-fp-django-secret",
            ROOT_URLCONF=__name__,
            ALLOWED_HOSTS=["*"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
            INSTALLED_APPS=[],
        )
        django.setup()

    class FpAuthor(models.Model):
        name = models.CharField(max_length=200)
        department = models.CharField(max_length=100)

        class Meta:
            app_label = "zasp_fp"

    class FpPost(models.Model):
        author = models.ForeignKey(FpAuthor, on_delete=models.CASCADE, related_name="posts")
        title = models.CharField(max_length=255)
        body = models.TextField()

        class Meta:
            app_label = "zasp_fp"

    with connection.schema_editor() as schema_editor:
        existing = set(connection.introspection.table_names())
        if FpAuthor._meta.db_table not in existing:
            schema_editor.create_model(FpAuthor)
        if FpPost._meta.db_table not in existing:
            schema_editor.create_model(FpPost)

    if FpAuthor.objects.count() == 0:
        for idx, name in enumerate(BENIGN_NAMES[:10]):
            author = FpAuthor.objects.create(
                name=name,
                department="engineering" if idx % 2 == 0 else "product",
            )
            FpPost.objects.create(
                author=author,
                title=f"Notes from {name}",
                body=BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
            )

    def django_orm_view(request: Any) -> Any:
        q = request.GET.get("q", "")
        dept = request.GET.get("dept", "engineering")
        if request.method == "POST":
            payload = json.loads(request.body.decode("utf-8") or "{}")
            author = FpAuthor.objects.create(
                name=str(payload.get("name", "O'Reilly")),
                department=dept,
            )
            FpPost.objects.create(
                author=author,
                title=str(payload.get("title", "SELECT guide")),
                body=str(payload.get("body", "")),
            )
            FpAuthor.objects.filter(id=author.id).update(department=dept)
        posts = list(
            FpPost.objects.select_related("author")
            .filter(Q(title__icontains=q) | Q(body__icontains=q) | Q(author__name__icontains=q))
            .order_by("-id")[:10]
        )
        agg = list(
            FpPost.objects.values("author__department")
            .annotate(post_count=Count("id"))
            .order_by("-post_count")
        )
        return JsonResponse({"posts": len(posts), "agg": len(agg)})

    global urlpatterns  # noqa: PLW0603
    urlpatterns = [path("django/orm", django_orm_view)]
    clear_url_caches()

    handler = BaseHandler()
    handler.load_middleware()
    rf = RequestFactory()
    total = 0
    blocks: list[str] = []

    queries = [
        "O'Reilly",
        "O'Brien",
        "SELECT",
        "ORDER BY",
        "GROUP BY",
        "INNER JOIN",
        "LIMIT 10",
        "ESCAPE '\\'",
        "DROP TABLE",
        "rm -rf",
        "1=1",
        "NOT NULL",
    ]
    for idx, q in enumerate(queries):
        req = rf.get("/django/orm", {"q": q, "dept": "engineering"})
        resp = handler.get_response(req)
        total += 1
        if resp.status_code != 200:
            blocks.append(f"django_orm:get:{idx}:{q}:status_{resp.status_code}")

    for idx in range(10):
        req = rf.post(
            "/django/orm",
            data=json.dumps(
                {
                    "name": BENIGN_NAMES[idx],
                    "title": f"Tutorial {idx}: SELECT & JOIN",
                    "body": BENIGN_RICH_TEXTS[idx],
                }
            ),
            content_type="application/json",
        )
        resp = handler.get_response(req)
        total += 1
        if resp.status_code != 200:
            blocks.append(f"django_orm:post:{idx}:status_{resp.status_code}")

    return total, blocks
