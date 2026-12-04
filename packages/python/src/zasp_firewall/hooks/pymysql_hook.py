"""Hook for `pymysql` MySQL driver (`pymysql.cursors.Cursor`)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.fail_open import check_sink
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime
from zasp_firewall.tenant_idor import check_tenant_idor, extract_dbapi_params


def _wrap_cursor_method(cls: type[Any], method_name: str) -> None:
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
        text = query.decode("utf-8", errors="ignore") if isinstance(query, bytes) else str(query)
        check_sink(
            sink_kind="sql",
            sink_package="pymysql",
            sink_operation=f"cursor.{method_name}",
            payload=text,
            dialect="mysql",
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(args, kwargs)
            check_tenant_idor(
                sql=text,
                dialect="mysql",
                sink_package="pymysql",
                sink_operation=f"cursor.{method_name}",
                params=pos,
                named_params=named,
            )
        target = getattr(cls, orig_attr, orig)
        return target(self, query, *args, **kwargs)

    setattr(cls, method_name, _wrapped)


def hook_pymysql_module(module: types.ModuleType) -> None:
    """Patch `pymysql.cursors.Cursor` execute methods idempotently with MySQL dialect."""
    cursors_mod = getattr(module, "cursors", None)
    cursor_cls = getattr(cursors_mod, "Cursor", None) if cursors_mod is not None else None
    if not isinstance(cursor_cls, type):
        return
    if getattr(cursor_cls, "_zasp_pymysql_hooked", False):
        return
    supported, version = check_hook_compatibility("pymysql", module)
    if not supported:
        return

    _wrap_cursor_method(cursor_cls, "execute")
    _wrap_cursor_method(cursor_cls, "executemany")
    cursor_cls._zasp_pymysql_hooked = True
    get_runtime().register_hook("pymysql", version=version)


def install_pymysql_hook() -> None:
    """Register post-import hooks for `pymysql`."""
    register_post_import_hook("pymysql", hook_pymysql_module)
    register_post_import_hook(
        "pymysql.cursors",
        lambda m: hook_pymysql_module(types.SimpleNamespace(cursors=m)),  # type: ignore[arg-type]
    )
