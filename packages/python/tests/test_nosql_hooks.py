"""Integration tests for `pymongo` and `motor` NoSQL injection hooks."""

from __future__ import annotations

import asyncio
import datetime
import re
from typing import Any

import bson
import motor.motor_asyncio
import pymongo
import pymongo.collection
import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime


def _make_pymongo_collection() -> pymongo.collection.Collection[Any]:
    client: pymongo.MongoClient[Any] = pymongo.MongoClient("mongodb://127.0.0.1:1", connect=False)
    return client["app"]["users"]


def _make_motor_collection() -> motor.motor_asyncio.AsyncIOMotorCollection[Any]:
    client: motor.motor_asyncio.AsyncIOMotorClient[Any] = motor.motor_asyncio.AsyncIOMotorClient(
        "mongodb://127.0.0.1:1", connect=False
    )
    return client["app"]["users"]


def test_pymongo_blocks_nosql_injection_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_pymongo_collection()
    driver_calls: list[str] = []

    for name in (
        "find",
        "find_one",
        "find_one_and_update",
        "find_one_and_delete",
        "find_one_and_replace",
        "update_one",
        "update_many",
        "delete_one",
        "delete_many",
        "count_documents",
        "aggregate",
    ):
        monkeypatch.setattr(
            pymongo.collection.Collection,
            f"_zasp_orig_{name}",
            lambda self, *a, _n=name, **kw: driver_calls.append(_n),
            raising=False,
        )

    runtime = get_runtime()
    runtime.drain_event_batch(100)

    # 1. Operator injection via real JSON body (`$ne: ""`)
    ctx = RequestContext(request_id="req_pymongo_atk_1", method="POST", route="/login")
    ctx.add_json_body(b'{"username":"admin","password":{"$ne":""}}')
    tok = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            coll.find_one({"username": "admin", "password": {"$ne": ""}})
        assert exc_info.value.rule_id == "nosql_injection"
        assert exc_info.value.request_id == "req_pymongo_atk_1"

        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.find({"username": "admin", "password": {"$ne": ""}})

        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.count_documents({"password": {"$ne": ""}})

        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.delete_one({"password": {"$ne": ""}})
    finally:
        reset_request_context(tok)

    # 2. Update operator injection (`$set` in update doc) & pipeline injection (`$lookup`)
    ctx2 = RequestContext(request_id="req_pymongo_atk_2", method="POST", route="/profile")
    ctx2.add_json_body(
        b'{"update":{"$set":{"role":"admin"}},"stage":{"$lookup":{"from":"secrets","localField":"_id","foreignField":"uid","as":"s"}}}'
    )
    tok2 = set_request_context(ctx2)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc2:
            coll.update_one({"_id": "u1"}, {"$set": {"role": "admin"}})
        assert exc2.value.rule_id == "nosql_injection"

        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.find_one_and_update({"_id": "u1"}, {"$set": {"role": "admin"}})

        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.aggregate(
                [
                    {"$match": {"active": True}},
                    {
                        "$lookup": {
                            "from": "secrets",
                            "localField": "_id",
                            "foreignField": "uid",
                            "as": "s",
                        }
                    },
                ]
            )
    finally:
        reset_request_context(tok2)

    # 3. $where JS injection
    ctx3 = RequestContext(
        request_id="req_pymongo_atk_3",
        method="GET",
        route="/search",
        inputs=[("query", "name", "' || '1'=='1")],
    )
    tok3 = set_request_context(ctx3)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError):
            coll.find({"$where": "this.name == '' || '1'=='1'"})
    finally:
        reset_request_context(tok3)

    assert driver_calls == []
    batch = runtime.drain_event_batch(100)
    assert len(batch["events"]) >= 1
    evt = batch["events"][0]
    assert evt["rule_id"] == "nosql_injection"
    assert evt["sink"]["kind"] == "nosql"
    assert evt["sink"]["package"] == "pymongo"
    assert "evidence" not in evt


def test_pymongo_allows_benign_queries_and_bson_types(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_pymongo_collection()
    executed: list[tuple[str, Any]] = []

    monkeypatch.setattr(
        pymongo.collection.Collection,
        "_zasp_orig_find_one",
        lambda self, flt=None, *a, **kw: (executed.append(("find_one", flt)), {"_id": "1"})[1],
        raising=False,
    )
    monkeypatch.setattr(
        pymongo.collection.Collection,
        "_zasp_orig_aggregate",
        lambda self, pipe, *a, **kw: (executed.append(("aggregate", pipe)), [])[1],
        raising=False,
    )
    monkeypatch.setattr(
        pymongo.collection.Collection,
        "_zasp_orig_update_one",
        lambda self, flt, upd, *a, **kw: (executed.append(("update_one", (flt, upd))), None)[1],
        raising=False,
    )

    ctx = RequestContext(request_id="req_pymongo_ok", method="POST", route="/orders")
    ctx.add_json_body(b'{"owner":"user_42","note":"$100 price in $HOME","category":"books"}')
    tok = set_request_context(ctx)
    try:
        res = coll.find_one(
            {
                "_id": bson.ObjectId(),
                "status": {"$in": ["open", "pending"]},
                "owner": "user_42",
                "note": "$100 price in $HOME",
                "created": {"$gte": datetime.datetime(2026, 1, 1)},
                "tag": re.compile(r"^book", re.IGNORECASE),
            }
        )
        assert res == {"_id": "1"}
        coll.update_one(
            {"owner": "user_42", "deleted": {"$ne": True}},
            {"$set": {"note": "$100 price in $HOME"}, "$inc": {"v": 1}},
        )
        coll.aggregate(
            [
                {"$match": {"category": "books", "active": True}},
                {"$limit": 10},
            ]
        )
    finally:
        reset_request_context(tok)

    assert [name for name, _ in executed] == ["find_one", "update_one", "aggregate"]


def test_pymongo_fails_open_on_injected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_pymongo_collection()
    executed: list[Any] = []

    monkeypatch.setattr(
        pymongo.collection.Collection,
        "_zasp_orig_find_one",
        lambda self, flt=None, *a, **kw: (executed.append(flt), {"ok": True})[1],
        raising=False,
    )

    ctx = RequestContext(request_id="req_pymongo_fault", method="POST", route="/login")
    ctx.add_json_body(b'{"password":{"$ne":""}}')
    tok = set_request_context(ctx)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("pymongo detector boom")))
    try:
        res = coll.find_one({"password": {"$ne": ""}})
        assert res == {"ok": True}
    finally:
        set_fault_injector(None)
        reset_request_context(tok)
        get_runtime().reset_circuit_breaker("pymongo")

    assert len(executed) == 1


def test_motor_blocks_nosql_injection_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_motor_collection()
    driver_calls: list[str] = []

    for name in ("find", "aggregate"):
        monkeypatch.setattr(
            motor.motor_asyncio.AsyncIOMotorCollection,
            f"_zasp_orig_{name}",
            lambda self, *a, _n=name, **kw: driver_calls.append(_n),
            raising=False,
        )

    async def _async_stub(self: Any, *args: Any, _n: str = "", **kwargs: Any) -> Any:
        driver_calls.append(_n)
        return None

    for name in (
        "find_one",
        "find_one_and_update",
        "find_one_and_delete",
        "find_one_and_replace",
        "update_one",
        "update_many",
        "delete_one",
        "delete_many",
        "count_documents",
    ):
        monkeypatch.setattr(
            motor.motor_asyncio.AsyncIOMotorCollection,
            f"_zasp_orig_{name}",
            lambda self, *a, _n=name, **kw: _async_stub(self, *a, _n=_n, **kw),
            raising=False,
        )

    async def _run() -> None:
        ctx = RequestContext(request_id="req_motor_atk", method="POST", route="/auth")
        ctx.add_json_body(b'{"username":"admin","password":{"$gt":""},"stage":{"$out":"leaked"}}')
        tok = set_request_context(ctx)
        try:
            with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
                await coll.find_one({"username": "admin", "password": {"$gt": ""}})
            assert exc_info.value.rule_id == "nosql_injection"
            assert exc_info.value.request_id == "req_motor_atk"

            with pytest.raises(zasp_firewall.FirewallBlockedError):
                coll.find({"password": {"$gt": ""}})

            with pytest.raises(zasp_firewall.FirewallBlockedError):
                await coll.update_one({"password": {"$gt": ""}}, {"$set": {"active": False}})

            with pytest.raises(zasp_firewall.FirewallBlockedError):
                await coll.delete_many({"password": {"$gt": ""}})

            with pytest.raises(zasp_firewall.FirewallBlockedError):
                coll.aggregate([{"$match": {}}, {"$out": "leaked"}])
        finally:
            reset_request_context(tok)

    asyncio.run(_run())
    assert driver_calls == []


def test_motor_allows_benign_async_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_motor_collection()
    executed: list[str] = []

    async def _fake_find_one(
        self: Any, flt: Any = None, *args: Any, **kwargs: Any
    ) -> dict[str, Any]:
        _ = (self, flt, args, kwargs)
        executed.append("find_one")
        return {"owner": "user_42"}

    monkeypatch.setattr(
        motor.motor_asyncio.AsyncIOMotorCollection,
        "_zasp_orig_find_one",
        _fake_find_one,
        raising=False,
    )
    monkeypatch.setattr(
        motor.motor_asyncio.AsyncIOMotorCollection,
        "_zasp_orig_find",
        lambda self, flt=None, *a, **kw: (executed.append("find"), "cursor")[1],
        raising=False,
    )

    async def _run() -> None:
        ctx = RequestContext(request_id="req_motor_ok", method="GET", route="/orders")
        ctx.add_query_string(b"owner=user_42&label=%24100+price")
        tok = set_request_context(ctx)
        try:
            doc = await coll.find_one(
                {"status": {"$in": ["open", "pending"]}, "owner": "user_42", "label": "$100 price"}
            )
            assert doc == {"owner": "user_42"}
            cur = coll.find({"owner": "user_42", "deleted": {"$ne": True}})
            assert cur == "cursor"
        finally:
            reset_request_context(tok)

    asyncio.run(_run())
    assert executed == ["find_one", "find"]


def test_motor_fails_open_on_injected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    zasp_firewall.protect()
    coll = _make_motor_collection()
    executed: list[str] = []

    async def _fake_find_one(
        self: Any, flt: Any = None, *args: Any, **kwargs: Any
    ) -> dict[str, Any]:
        _ = (self, flt, args, kwargs)
        executed.append("find_one")
        return {"allowed": True}

    monkeypatch.setattr(
        motor.motor_asyncio.AsyncIOMotorCollection,
        "_zasp_orig_find_one",
        _fake_find_one,
        raising=False,
    )

    async def _run() -> None:
        ctx = RequestContext(request_id="req_motor_fault", method="POST", route="/auth")
        ctx.add_json_body(b'{"password":{"$ne":""}}')
        tok = set_request_context(ctx)
        set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("motor detector boom")))
        try:
            res = await coll.find_one({"password": {"$ne": ""}})
            assert res == {"allowed": True}
        finally:
            set_fault_injector(None)
            reset_request_context(tok)
            get_runtime().reset_circuit_breaker("motor")

    asyncio.run(_run())
    assert executed == ["find_one"]
