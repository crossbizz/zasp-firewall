"""Exceptions raised by zasp-firewall when a sink action is intentionally blocked."""

from __future__ import annotations


class FirewallBlockedError(Exception):
    """Raised at a blocked sink with rule_id, request_id, and optional HTTP status/retry_after."""

    def __init__(
        self,
        rule_id: str,
        request_id: str | None = None,
        message: str | None = None,
        *,
        status_code: int = 403,
        retry_after: int | None = None,
    ):
        self.rule_id = rule_id
        self.request_id = request_id
        self.status_code = int(status_code)
        self.retry_after = int(retry_after) if retry_after is not None else None
        super().__init__(message or f"Request blocked by zasp-firewall ({rule_id})")
