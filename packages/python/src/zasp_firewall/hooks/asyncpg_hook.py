"""Hook for `asyncpg` Postgres async driver (`Connection` query methods)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.fail_open import check_sink
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime
from zasp_firewall.tenant_idor import check_tenant_idor, extract_dbapi_params

_ASYNCPG_METHODS = ("execute", "executemany", "fetch", "fetchrow", "fetchval", "prepare")


def _wrap_asyncpg_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    async def _wrapped(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
        text = query.decode("utf-8", errors="ignore") if isinstance(query, bytes) else str(query)
        check_sink(
            sink_kind="sql",
            sink_package="asyncpg",
            sink_operation=f"connection.{method_name}",
            payload=text,
            dialect="postgres",
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(
                args, kwargs, positional_varargs=method_name != "executemany"
            )
            check_tenant_idor(
                sql=text,
                dialect="postgres",
                sink_package="asyncpg",
                sink_operation=f"connection.{method_name}",
                params=pos,
                named_params=named,
            )
        target = getattr(cls, orig_attr, orig)
        return await target(self, query, *args, **kwargs)

    setattr(cls, method_name, _wrapped)


def hook_asyncpg_module(module: types.ModuleType) -> None:
    """Patch `asyncpg.connection.Connection` async SQL methods idempotently."""
    conn_mod = getattr(module, "connection", None)
    conn_cls = getattr(conn_mod, "Connection", None) if conn_mod is not None else None
    if not isinstance(conn_cls, type):
        return
    if getattr(conn_cls, "_zasp_asyncpg_hooked", False):
        return
    supported, version = check_hook_compatibility("asyncpg", module)
    if not supported:
        return

    for method_name in _ASYNCPG_METHODS:
        _wrap_asyncpg_method(conn_cls, method_name)

    conn_cls._zasp_asyncpg_hooked = True
    get_runtime().register_hook("asyncpg", version=version)


def _hook_connection_submodule(module: types.ModuleType) -> None:
    hook_asyncpg_module(types.SimpleNamespace(connection=module))  # type: ignore[arg-type]


def install_asyncpg_hook() -> None:
    """Register post-import hooks for `asyncpg`."""
    register_post_import_hook("asyncpg", hook_asyncpg_module)
    register_post_import_hook("asyncpg.connection", _hook_connection_submodule)
