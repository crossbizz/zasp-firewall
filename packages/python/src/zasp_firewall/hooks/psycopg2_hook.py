"""Hook for `psycopg2` Postgres driver via `connect()` proxy."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.db_proxy import ProxiedConnection
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime


def hook_psycopg2_module(module: types.ModuleType) -> None:
    """Wrap `psycopg2.connect` idempotently so cursors check queries with dialect `postgres`."""
    if getattr(module, "_zasp_psycopg2_hooked", False):
        return
    supported, version = check_hook_compatibility("psycopg2", module)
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
            return ProxiedConnection(conn, package="psycopg2", dialect="postgres")
        except Exception:
            return conn

    module.connect = _wrapped_connect  # type: ignore[attr-defined]
    module._zasp_psycopg2_hooked = True  # type: ignore[attr-defined]
    get_runtime().register_hook("psycopg2", version=version)


def install_psycopg2_hook() -> None:
    """Register post-import hook for `psycopg2` (zero import-time dependency)."""
    register_post_import_hook("psycopg2", hook_psycopg2_module)
