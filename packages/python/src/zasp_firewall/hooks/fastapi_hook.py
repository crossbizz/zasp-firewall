"""Auto-instrumentation hook for FastAPI applications."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware
from zasp_firewall.runtime import get_runtime


def _make_blocked_exception_handler(json_response_cls: Any) -> Any:
    async def _handle_blocked(request: Any, exc: FirewallBlockedError) -> Any:
        from zasp_firewall.ux import resolve_blocked_response

        ctx = get_request_context()
        request_id = exc.request_id or (ctx.request_id if ctx is not None else "req_unknown")
        route = (
            ctx.route
            if ctx is not None
            else str(getattr(getattr(request, "url", None), "path", ""))
        )
        method = ctx.method if ctx is not None else str(getattr(request, "method", "GET"))
        status, body_obj, extra_headers = resolve_blocked_response(
            request_id=request_id,
            route=route,
            method=method,
            handler=get_runtime().block_handler,
            default_status=getattr(exc, "status_code", 403),
            retry_after=getattr(exc, "retry_after", None),
        )
        filtered = {
            k: v
            for k, v in extra_headers.items()
            if k.lower() not in {"content-type", "content-length"}
        }
        return json_response_cls(content=body_obj, status_code=status, headers=filtered)

    return _handle_blocked


def hook_fastapi_module(module: types.ModuleType) -> None:
    """Patch `fastapi.FastAPI.__init__` so new apps automatically install Zasp ASGI middleware."""
    fastapi_cls = getattr(module, "FastAPI", None)
    if fastapi_cls is None or getattr(fastapi_cls, "_zasp_fastapi_hooked", False):
        return
    supported, version = check_hook_compatibility("fastapi", module)
    if not supported:
        return

    json_response_cls = getattr(getattr(module, "responses", None), "JSONResponse", None)
    if json_response_cls is None:
        try:
            from starlette.responses import JSONResponse as _StarletteJSONResponse

            json_response_cls = _StarletteJSONResponse
        except Exception:
            json_response_cls = None

    orig_init = fastapi_cls.__init__

    @functools.wraps(orig_init)
    def _wrapped_init(self: Any, *args: Any, **kwargs: Any) -> None:
        orig_init(self, *args, **kwargs)
        try:
            if not getattr(self, "_zasp_middleware_installed", False):
                self.add_middleware(ZaspASGIFirewallMiddleware)
                if json_response_cls is not None and hasattr(self, "add_exception_handler"):
                    self.add_exception_handler(
                        FirewallBlockedError,
                        _make_blocked_exception_handler(json_response_cls),
                    )
                self._zasp_middleware_installed = True
        except Exception:
            return

    fastapi_cls.__init__ = _wrapped_init
    fastapi_cls._zasp_fastapi_hooked = True
    get_runtime().register_hook("fastapi", version=version)


def install_fastapi_hook() -> None:
    """Register post-import hook for `fastapi`."""
    register_post_import_hook("fastapi", hook_fastapi_module)
