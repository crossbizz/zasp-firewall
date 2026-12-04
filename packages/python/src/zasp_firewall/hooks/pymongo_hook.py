"""Hook for `pymongo` synchronous MongoDB driver (`Collection` query/update/pipeline methods)."""

from __future__ import annotations

import contextvars
import functools
import json
import re
import types
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.fail_open import check_sink
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime

IN_NOSQL_OP: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_nosql_op",
    default=False,
)

# Maps Collection method name -> tuple of (positional_index, kwarg_name) document slots to check.
MONGO_METHOD_SLOTS: dict[str, tuple[tuple[int, str], ...]] = {
    "find": ((0, "filter"),),
    "find_one": ((0, "filter"),),
    "find_one_and_update": ((0, "filter"), (1, "update")),
    "find_one_and_delete": ((0, "filter"),),
    "find_one_and_replace": ((0, "filter"), (1, "replacement")),
    "update_one": ((0, "filter"), (1, "update")),
    "update_many": ((0, "filter"), (1, "update")),
    "delete_one": ((0, "filter"),),
    "delete_many": ((0, "filter"),),
    "count_documents": ((0, "filter"),),
    "aggregate": ((0, "pipeline"),),
}


def _bson_default(obj: Any) -> Any:
    if isinstance(obj, re.Pattern):
        return obj.pattern
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="ignore")
    return str(obj)


def serialize_mongo_document(doc: Any) -> str:
    """Safely serialize a MongoDB filter, update, or aggregation pipeline to JSON."""
    if doc is None:
        return ""
    if isinstance(doc, str):
        return doc
    try:
        return json.dumps(doc, default=_bson_default, separators=(",", ":"))
    except Exception:
        return str(doc)


def extract_mongo_documents(
    method_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> list[Any]:
    """Extract document/pipeline arguments for a MongoDB Collection method."""
    slots = MONGO_METHOD_SLOTS.get(method_name, ())
    docs: list[Any] = []
    for pos, kw in slots:
        if pos < len(args):
            doc = args[pos]
        else:
            doc = kwargs.get(kw)
        if doc is not None:
            docs.append(doc)
    return docs


def check_mongo_call(
    *,
    sink_package: str,
    method_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> None:
    """Check all MongoDB document/pipeline arguments against `zasp-core`."""
    ctx = get_request_context()
    if ctx is None or not ctx.inputs:
        return
    docs = extract_mongo_documents(method_name, args, kwargs)
    for doc in docs:
        payload = serialize_mongo_document(doc)
        if not payload:
            continue
        check_sink(
            sink_kind="nosql",
            sink_package=sink_package,
            sink_operation=f"collection.{method_name}",
            payload=payload,
            dialect="mongodb",
        )


def _wrap_pymongo_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        target = getattr(cls, orig_attr, orig)
        if IN_NOSQL_OP.get():
            return target(self, *args, **kwargs)
        check_mongo_call(
            sink_package="pymongo",
            method_name=method_name,
            args=args,
            kwargs=kwargs,
        )
        token = IN_NOSQL_OP.set(True)
        try:
            return target(self, *args, **kwargs)
        finally:
            IN_NOSQL_OP.reset(token)

    setattr(cls, method_name, _wrapped)


def hook_pymongo_module(module: types.ModuleType) -> None:
    """Patch `pymongo.collection.Collection` methods idempotently."""
    coll_mod = getattr(module, "collection", None)
    coll_cls = getattr(coll_mod, "Collection", None) if coll_mod is not None else None
    if not isinstance(coll_cls, type):
        return
    if getattr(coll_cls, "_zasp_pymongo_hooked", False):
        return
    supported, version = check_hook_compatibility("pymongo", module)
    if not supported:
        return

    for method_name in MONGO_METHOD_SLOTS:
        _wrap_pymongo_method(coll_cls, method_name)

    coll_cls._zasp_pymongo_hooked = True
    get_runtime().register_hook("pymongo", version=version)


def _hook_collection_submodule(module: types.ModuleType) -> None:
    hook_pymongo_module(types.SimpleNamespace(collection=module))  # type: ignore[arg-type]


def install_pymongo_hook() -> None:
    """Register post-import hooks for `pymongo`."""
    register_post_import_hook("pymongo", hook_pymongo_module)
    register_post_import_hook("pymongo.collection", _hook_collection_submodule)
