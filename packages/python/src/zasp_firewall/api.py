"""Public API surface for zasp-firewall."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.hooks import install_default_hooks
from zasp_firewall.runtime import get_runtime


def protect() -> None:
    """Start the firewall and install default hooks. Safe to call more than once."""
    runtime = get_runtime()
    if runtime.protected:
        return
    runtime.reload_env_config()
    install_default_hooks()
    runtime.start_policy_watcher()
    runtime.start_remote_policy_poller()
    runtime.start_reporter()
    runtime.protected = True
    runtime.log_startup()


def set_user(user_id: str, role: str | None = None) -> None:
    """Attach the authenticated user to the current request context and enforce user controls."""
    ctx = get_request_context()
    if ctx is not None:
        new_id = str(user_id)
        changed = ctx.user_id != new_id
        ctx.user_id = new_id
        ctx.user_role = str(role) if role is not None else None
        if changed:
            from zasp_firewall.ingress import check_ingress_access

            check_ingress_access(ctx, "ingress", user_only=True)


def set_agent(agent_id: str) -> None:
    """Attach the AI agent identity to the current request context."""
    ctx = get_request_context()
    if ctx is not None:
        ctx.agent_id = str(agent_id)


def set_tenant(tenant_id: str) -> None:
    """Attach the tenant identifier to the current request context."""
    ctx = get_request_context()
    if ctx is not None:
        ctx.tenant_id = str(tenant_id)


def on_block(handler: Callable[[Any], Any] | None) -> None:
    """Register (or clear) a custom handler invoked when a request is blocked."""
    get_runtime().block_handler = handler


def shutdown(*, timeout_ms: float = 500.0) -> None:
    """Stop background watchers and flush pending events bounded at `timeout_ms`."""
    get_runtime().shutdown(timeout_ms=timeout_ms)
