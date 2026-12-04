"""Auto-instrumentation hook for Flask applications."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.middleware.wsgi import ZaspWSGIFirewallMiddleware
from zasp_firewall.runtime import get_runtime


def hook_flask_module(module: types.ModuleType) -> None:
    """Patch `flask.Flask` so requests run inside `ZaspWSGIFirewallMiddleware` and return 403."""
    flask_cls = getattr(module, "Flask", None)
    if flask_cls is None or getattr(flask_cls, "_zasp_flask_hooked", False):
        return
    supported, version = check_hook_compatibility("flask", module)
    if not supported:
        return

    orig_wsgi_app = flask_cls.wsgi_app
    flask_cls._zasp_orig_wsgi_app = orig_wsgi_app

    @functools.wraps(orig_wsgi_app)
    def _wrapped_wsgi_app(self: Any, environ: dict[str, Any], start_response: Any) -> Any:
        target = getattr(flask_cls, "_zasp_orig_wsgi_app", orig_wsgi_app)
        middleware = ZaspWSGIFirewallMiddleware(lambda env, sr: target(self, env, sr))
        return middleware(environ, start_response)

    flask_cls.wsgi_app = _wrapped_wsgi_app

    orig_dispatch = getattr(flask_cls, "dispatch_request", None)
    if orig_dispatch is not None:
        flask_cls._zasp_orig_dispatch_request = orig_dispatch

        @functools.wraps(orig_dispatch)
        def _wrapped_dispatch_request(self: Any) -> Any:
            try:
                req = getattr(module, "request", None)
                url_rule = getattr(req, "url_rule", None)
                rule_path = getattr(url_rule, "rule", None)
                if isinstance(rule_path, str) and rule_path:
                    method = str(getattr(req, "method", "GET") or "GET").upper()
                    get_runtime().discovery.record_route(method, rule_path, is_template=True)
                    from zasp_firewall.context import get_request_context

                    active_ctx = get_request_context()
                    if active_ctx is not None:
                        active_ctx._route_recorded = True
            except Exception:
                pass
            target = getattr(flask_cls, "_zasp_orig_dispatch_request", orig_dispatch)
            return target(self)

        flask_cls.dispatch_request = _wrapped_dispatch_request

    # Prevent Flask's error handlers from converting `FirewallBlockedError` into HTTP 500.
    for exc_method in ("handle_user_exception", "handle_exception"):
        orig_handler = getattr(flask_cls, exc_method, None)
        if orig_handler is None:
            continue
        orig_attr = f"_zasp_orig_{exc_method}"
        setattr(flask_cls, orig_attr, orig_handler)

        def _make_exc_wrapper(orig_fn: Any, attr: str) -> Any:
            @functools.wraps(orig_fn)
            def _wrapped_exc(self: Any, e: Exception) -> Any:
                if isinstance(e, FirewallBlockedError):
                    raise e
                target = getattr(flask_cls, attr, orig_fn)
                return target(self, e)

            return _wrapped_exc

        setattr(flask_cls, exc_method, _make_exc_wrapper(orig_handler, orig_attr))

    flask_cls._zasp_flask_hooked = True
    get_runtime().register_hook("flask", version=version)


def install_flask_hook() -> None:
    """Register post-import hook for `flask`."""
    register_post_import_hook("flask", hook_flask_module)
