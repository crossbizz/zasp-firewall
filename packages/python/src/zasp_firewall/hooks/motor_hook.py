"""Hook for `motor` async MongoDB driver (`AsyncIOMotorCollection` methods)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.hooks.pymongo_hook import IN_NOSQL_OP, MONGO_METHOD_SLOTS, check_mongo_call
from zasp_firewall.runtime import get_runtime

# `find` and `aggregate` return lazy async cursors synchronously without awaiting.
_SYNC_CURSOR_METHODS = frozenset({"find", "aggregate"})


def _wrap_motor_sync_method(cls: type[Any], method_name: str) -> None:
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
            sink_package="motor",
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


def _wrap_motor_async_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    async def _wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        target = getattr(cls, orig_attr, orig)
        if IN_NOSQL_OP.get():
            return await target(self, *args, **kwargs)
        check_mongo_call(
            sink_package="motor",
            method_name=method_name,
            args=args,
            kwargs=kwargs,
        )
        token = IN_NOSQL_OP.set(True)
        try:
            return await target(self, *args, **kwargs)
        finally:
            IN_NOSQL_OP.reset(token)

    setattr(cls, method_name, _wrapped)


def hook_motor_module(module: types.ModuleType) -> None:
    """Patch `motor.motor_asyncio.AsyncIOMotorCollection` methods idempotently."""
    coll_cls = getattr(module, "AsyncIOMotorCollection", None)
    if coll_cls is None:
        asyncio_mod = getattr(module, "motor_asyncio", None)
        coll_cls = (
            getattr(asyncio_mod, "AsyncIOMotorCollection", None)
            if asyncio_mod is not None
            else None
        )
    if not isinstance(coll_cls, type):
        return
    if getattr(coll_cls, "_zasp_motor_hooked", False):
        return
    supported, version = check_hook_compatibility("motor", module)
    if not supported:
        return

    for method_name in MONGO_METHOD_SLOTS:
        if method_name in _SYNC_CURSOR_METHODS:
            _wrap_motor_sync_method(coll_cls, method_name)
        else:
            _wrap_motor_async_method(coll_cls, method_name)

    coll_cls._zasp_motor_hooked = True
    get_runtime().register_hook("motor", version=version)


def install_motor_hook() -> None:
    """Register post-import hooks for `motor` and `motor.motor_asyncio`."""
    register_post_import_hook("motor", hook_motor_module)
    register_post_import_hook("motor.motor_asyncio", hook_motor_module)
