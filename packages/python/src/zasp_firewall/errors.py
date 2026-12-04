"""Exceptions raised by zasp-firewall when a sink action is intentionally blocked."""

from __future__ import annotations


class FirewallBlockedError(Exception):
    """Raised at a blocked sink. Carries rule_id and request_id only."""

    def __init__(self, rule_id: str, request_id: str | None = None, message: str | None = None):
        self.rule_id = rule_id
        self.request_id = request_id
        super().__init__(message or f"Request blocked by zasp-firewall ({rule_id})")
