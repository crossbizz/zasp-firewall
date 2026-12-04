"""Public API surface for zasp-firewall (Milestone M0 scaffold)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

_PROTECTED = False
_BLOCK_HANDLER: Callable[[Any], Any] | None = None


def protect() -> None:
    """Start the firewall. Safe to call more than once."""
    global _PROTECTED
    if _PROTECTED:
        return
    _PROTECTED = True


def set_user(user_id: str, role: str | None = None) -> None:
    """Attach the authenticated user to the current request context."""
    _ = (user_id, role)


def set_agent(agent_id: str) -> None:
    """Attach the AI agent identity to the current request context."""
    _ = agent_id


def set_tenant(tenant_id: str) -> None:
    """Attach the tenant identifier to the current request context."""
    _ = tenant_id


def on_block(handler: Callable[[Any], Any]) -> None:
    """Register a custom response handler invoked when a request is blocked."""
    global _BLOCK_HANDLER
    _BLOCK_HANDLER = handler
