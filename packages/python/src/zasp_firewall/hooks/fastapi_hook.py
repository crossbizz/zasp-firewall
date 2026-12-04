"""Auto-instrumentation hook for FastAPI applications."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware
from zasp_firewall.runtime import get_runtime


def hook_fastapi_module(module: types.ModuleType) -> None:
    """Patch `fastapi.FastAPI.__init__` so new apps automatically install Zasp ASGI middleware."""
    fastapi_cls = getattr(module, "FastAPI", None)
    if fastapi_cls is None or getattr(fastapi_cls, "_zasp_fastapi_hooked", False):
        return
    supported, version = check_hook_compatibility("fastapi", module)
    if not supported:
        return

    orig_init = fastapi_cls.__init__

    @functools.wraps(orig_init)
    def _wrapped_init(self: Any, *args: Any, **kwargs: Any) -> None:
        orig_init(self, *args, **kwargs)
        try:
            if not getattr(self, "_zasp_middleware_installed", False):
                self.add_middleware(ZaspASGIFirewallMiddleware)
                self._zasp_middleware_installed = True
        except Exception:
            return

    fastapi_cls.__init__ = _wrapped_init
    fastapi_cls._zasp_fastapi_hooked = True
    get_runtime().register_hook("fastapi", version=version)


def install_fastapi_hook() -> None:
    """Register post-import hook for `fastapi`."""
    register_post_import_hook("fastapi", hook_fastapi_module)
