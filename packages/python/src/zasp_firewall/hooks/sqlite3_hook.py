"""Hook for Python stdlib `sqlite3` driver via `connect()` proxy."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.db_proxy import ProxiedConnection
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime


def hook_sqlite3_module(module: types.ModuleType) -> None:
    """Wrap `sqlite3.connect` idempotently so connections check queries via `zasp-core`."""
    if getattr(module, "_zasp_sqlite3_hooked", False):
        return
    supported, version = check_hook_compatibility("sqlite3", module)
    if not supported:
        return
    orig_connect = getattr(module, "connect", None)
    if orig_connect is None:
        return

    module._zasp_orig_connect = orig_connect  # type: ignore[attr-defined]

    @functools.wraps(orig_connect)
    def _wrapped_connect(*args: Any, **kwargs: Any) -> Any:
        target = getattr(module, "_zasp_orig_connect", orig_connect)
        conn = target(*args, **kwargs)
        try:
            return ProxiedConnection(conn, package="sqlite3", dialect="sqlite")
        except Exception:
            return conn

    module.connect = _wrapped_connect  # type: ignore[attr-defined]
    module._zasp_sqlite3_hooked = True  # type: ignore[attr-defined]
    get_runtime().register_hook("sqlite3", version=version)


def install_sqlite3_hook() -> None:
    """Register post-import hooks for `sqlite3` and `sqlite3.dbapi2` (used by Django)."""
    register_post_import_hook("sqlite3", hook_sqlite3_module)
    register_post_import_hook("sqlite3.dbapi2", hook_sqlite3_module)
