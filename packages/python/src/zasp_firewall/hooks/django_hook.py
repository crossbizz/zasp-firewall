"""Auto-instrumentation hook for Django (`BaseHandler`)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.context import (
    get_request_context,
    reset_request_context,
    set_request_context,
)
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.middleware.django import (
    build_context_from_django_request,
    make_django_blocked_response,
    record_django_route,
)
from zasp_firewall.runtime import get_runtime


def hook_django_base_handler(module: types.ModuleType) -> None:
    """Wrap Django `BaseHandler` sync/async request dispatch and exception handling."""
    handler_cls = getattr(module, "BaseHandler", None)
    if handler_cls is None or getattr(handler_cls, "_zasp_django_hooked", False):
        return
    supported, version = check_hook_compatibility("django", module)
    if not supported:
        return

    orig_get_response = getattr(handler_cls, "get_response", None)
    if orig_get_response is not None:
        handler_cls._zasp_orig_get_response = orig_get_response

        @functools.wraps(orig_get_response)
        def _wrapped_get_response(self: Any, request: Any) -> Any:
            target = getattr(handler_cls, "_zasp_orig_get_response", orig_get_response)
            if get_request_context() is not None:
                return target(self, request)
            ctx = build_context_from_django_request(request)
            token = set_request_context(ctx)
            response: Any = None
            try:
                runtime = get_runtime()
                if runtime.has_ingress_rules or runtime.has_rate_limits:
                    from zasp_firewall.ingress import check_ingress_access

                    check_ingress_access(ctx, "django")
                response = target(self, request)
                return response
            except FirewallBlockedError as exc:
                return make_django_blocked_response(exc, ctx)
            finally:
                record_django_route(request, response, ctx)
                reset_request_context(token)

        handler_cls.get_response = _wrapped_get_response

    orig_get_response_async = getattr(handler_cls, "get_response_async", None)
    if orig_get_response_async is not None:
        handler_cls._zasp_orig_get_response_async = orig_get_response_async

        @functools.wraps(orig_get_response_async)
        async def _wrapped_get_response_async(self: Any, request: Any) -> Any:
            target = getattr(handler_cls, "_zasp_orig_get_response_async", orig_get_response_async)
            if get_request_context() is not None:
                return await target(self, request)
            ctx = build_context_from_django_request(request)
            token = set_request_context(ctx)
            response: Any = None
            try:
                runtime = get_runtime()
                if runtime.has_ingress_rules or runtime.has_rate_limits:
                    from zasp_firewall.ingress import check_ingress_access

                    check_ingress_access(ctx, "django")
                response = await target(self, request)
                return response
            except FirewallBlockedError as exc:
                return make_django_blocked_response(exc, ctx)
            finally:
                record_django_route(request, response, ctx)
                reset_request_context(token)

        handler_cls.get_response_async = _wrapped_get_response_async

    orig_proc_exc = getattr(handler_cls, "process_exception_by_middleware", None)
    if orig_proc_exc is not None:
        handler_cls._zasp_orig_process_exception = orig_proc_exc

        @functools.wraps(orig_proc_exc)
        def _wrapped_process_exception(self: Any, exception: Exception, request: Any) -> Any:
            target = getattr(handler_cls, "_zasp_orig_process_exception", orig_proc_exc)
            resp = target(self, exception, request)
            if resp is not None:
                return resp
            if isinstance(exception, FirewallBlockedError):
                return make_django_blocked_response(exception, get_request_context())
            return None

        handler_cls.process_exception_by_middleware = _wrapped_process_exception

    handler_cls._zasp_django_hooked = True
    get_runtime().register_hook("django", version=version)


def install_django_hook() -> None:
    """Register post-import hook for `django.core.handlers.base`."""
    register_post_import_hook("django.core.handlers.base", hook_django_base_handler)
