"""Hook for `psycopg` (v3) sync and async cursors."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.fail_open import check_sink
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime
from zasp_firewall.tenant_idor import check_tenant_idor, extract_dbapi_params


def _extract_psycopg_query(query: Any, cursor: Any) -> str:
    if isinstance(query, str):
        return query
    if isinstance(query, (bytes, bytearray)):
        return query.decode("utf-8", errors="ignore")
    if hasattr(query, "as_string"):
        try:
            conn = getattr(cursor, "_conn", None) or getattr(cursor, "connection", None)
            return str(query.as_string(conn))
        except Exception:
            return ""
    return str(query) if query is not None else ""


def _wrap_sync_cursor_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_psycopg_query(query, self)
        check_sink(
            sink_kind="sql",
            sink_package="psycopg",
            sink_operation=f"cursor.{method_name}",
            payload=text,
            dialect="postgres",
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(args, kwargs)
            check_tenant_idor(
                sql=text,
                dialect="postgres",
                sink_package="psycopg",
                sink_operation=f"cursor.{method_name}",
                params=pos,
                named_params=named,
            )
        target = getattr(cls, orig_attr, orig)
        return target(self, query, *args, **kwargs)

    setattr(cls, method_name, _wrapped)


def _wrap_async_cursor_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    async def _wrapped(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_psycopg_query(query, self)
        check_sink(
            sink_kind="sql",
            sink_package="psycopg",
            sink_operation=f"async_cursor.{method_name}",
            payload=text,
            dialect="postgres",
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(args, kwargs)
            check_tenant_idor(
                sql=text,
                dialect="postgres",
                sink_package="psycopg",
                sink_operation=f"async_cursor.{method_name}",
                params=pos,
                named_params=named,
            )
        target = getattr(cls, orig_attr, orig)
        return await target(self, query, *args, **kwargs)

    setattr(cls, method_name, _wrapped)


def hook_psycopg_module(module: types.ModuleType) -> None:
    """Wrap `psycopg` v3 `Cursor` and `AsyncCursor` execute methods idempotently."""
    if getattr(module, "_zasp_psycopg_hooked", False):
        return
    supported, version = check_hook_compatibility("psycopg", module)
    if not supported:
        return

    sync_cursor = getattr(module, "Cursor", None)
    if isinstance(sync_cursor, type):
        _wrap_sync_cursor_method(sync_cursor, "execute")
        _wrap_sync_cursor_method(sync_cursor, "executemany")

    async_cursor = getattr(module, "AsyncCursor", None)
    if isinstance(async_cursor, type):
        _wrap_async_cursor_method(async_cursor, "execute")
        _wrap_async_cursor_method(async_cursor, "executemany")

    module._zasp_psycopg_hooked = True  # type: ignore[attr-defined]
    get_runtime().register_hook("psycopg", version=version)


def install_psycopg_hook() -> None:
    """Register post-import hook for `psycopg` (v3)."""
    register_post_import_hook("psycopg", hook_psycopg_module)
