"""Per-request ContextVar state and bounded input extraction for Python."""

from __future__ import annotations

import contextlib
import contextvars
import itertools
import json
import os
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

MAX_INPUT_VALUES = 512
MAX_INPUT_BYTES = 64 * 1024
MAX_JSON_DEPTH = 8

_PROC_PREFIX = os.urandom(3).hex()
_REQ_COUNTER = itertools.count(1)


def _next_request_id() -> str:
    return f"req_{_PROC_PREFIX}{next(_REQ_COUNTER):06x}"


InputTuple = tuple[str, str, str]

_SKIP_HEADERS = {
    "authorization",
    "content-length",
    "content-type",
    "host",
    "connection",
    "accept",
    "accept-encoding",
    "accept-language",
    "user-agent",
    "cookie",
}
_SKIP_HEADERS_BYTES = {
    h.encode("ascii") for h in _SKIP_HEADERS if h not in {"user-agent", "cookie"}
}


@dataclass(slots=True)
class RequestContext:
    """Active HTTP/task request context stored in a ContextVar."""

    request_id: str = field(default_factory=_next_request_id)
    method: str = ""
    route: str = ""
    client_ip: str | None = None
    forwarded_for: str | None = None
    user_agent: str | None = None
    user_id: str | None = None
    user_role: str | None = None
    agent_id: str | None = None
    tenant_id: str | None = None
    inputs: list[InputTuple] = field(default_factory=list)
    resolved_hosts: dict[str, str] = field(default_factory=dict)
    _total_bytes: int = 0
    _cached_request_json: str | None = field(default=None, init=False, repr=False)
    _route_recorded: bool = field(default=False, init=False, repr=False)

    def add_input(self, source: str, path: str, value: Any) -> bool:
        """Append one user-controlled string value within memory and count bounds."""
        if value is None:
            return False
        text = value if isinstance(value, str) else str(value)
        if not text:
            return False
        if len(self.inputs) >= MAX_INPUT_VALUES:
            return False
        size = len(text) if text.isascii() else len(text.encode("utf-8", errors="ignore"))
        if self._total_bytes + size > MAX_INPUT_BYTES:
            return False
        self._total_bytes += size
        self.inputs.append((source, path or "root", text))
        return True

    def add_json_body(self, raw_body: bytes) -> None:
        """Parse and flatten a JSON request body into dotted/indexed input paths."""
        if not raw_body:
            return
        try:
            parsed = json.loads(raw_body.decode("utf-8", errors="ignore"))
        except (ValueError, TypeError):
            return
        self._flatten_value("body", "", parsed, 0)

    def add_form_body(self, raw_body: bytes) -> None:
        """Parse URL-encoded form body pairs into `body` inputs."""
        if not raw_body:
            return
        try:
            text = raw_body.decode("utf-8", errors="ignore")
            for key, val in urllib.parse.parse_qsl(text, keep_blank_values=True):
                if val:
                    self.add_input("body", key, val)
                elif "$" in key:
                    self.add_input("body", key, key)
        except Exception:
            return

    def add_query_string(self, query_bytes: bytes) -> None:
        """Parse query string parameters into `query` inputs."""
        if not query_bytes:
            return
        text = query_bytes.decode("utf-8", errors="ignore")
        has_encoded = "%" in text or "+" in text
        for pair in text.split("&"):
            if not pair:
                continue
            key, sep, val = pair.partition("=")
            if has_encoded:
                if "%" in key or "+" in key:
                    key = urllib.parse.unquote_plus(key)
                if val and ("%" in val or "+" in val):
                    val = urllib.parse.unquote_plus(val)
            if sep and val:
                self.add_input("query", key, val)
            elif "$" in key:
                self.add_input("query", key, key)

    def add_headers(self, raw_headers: list[tuple[bytes, bytes]]) -> None:
        """Capture custom headers and cookie values while skipping auth/transport headers."""
        for raw_k, raw_v in raw_headers:
            if raw_k in _SKIP_HEADERS_BYTES:
                continue
            low_b = raw_k.lower()
            if low_b in _SKIP_HEADERS_BYTES:
                continue
            key = low_b.decode("latin1")
            val = raw_v.decode("latin1")
            if key == "user-agent":
                self.user_agent = val
                continue
            if key == "x-forwarded-for":
                self.forwarded_for = val
                self.add_input("header", key, val)
                continue
            if key == "x-zasp-agent-id":
                cleaned = val.strip()
                if cleaned and not self.agent_id:
                    self.agent_id = cleaned
                continue
            if key == "cookie":
                for part in val.split(";"):
                    if "=" in part:
                        ck, cv = part.split("=", 1)
                        self.add_input("cookie", ck.strip(), cv.strip())
                continue
            if key in _SKIP_HEADERS:
                continue
            self.add_input("header", key, val)

    def _flatten_value(self, source: str, prefix: str, value: Any, depth: int) -> None:
        if depth > MAX_JSON_DEPTH or len(self.inputs) >= MAX_INPUT_VALUES:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                key_str = str(k)
                next_path = f"{prefix}.{key_str}" if prefix else key_str
                if key_str.startswith("$"):
                    self.add_input(source, next_path, key_str)
                self._flatten_value(source, next_path, v, depth + 1)
        elif isinstance(value, list):
            for idx, item in enumerate(value):
                next_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
                self._flatten_value(source, next_path, item, depth + 1)
        elif isinstance(value, (str, int, float, bool)):
            self.add_input(source, prefix or "root", value)

    def to_request_json(self) -> str:
        if self._cached_request_json is not None:
            return self._cached_request_json
        payload: dict[str, Any] = {}
        if self.request_id:
            payload["id"] = self.request_id
        if self.method:
            payload["method"] = self.method
        if self.route:
            payload["route"] = self.route
        if self.client_ip:
            payload["client_ip"] = self.client_ip
        if self.user_agent:
            payload["user_agent"] = self.user_agent
        encoded = json.dumps(payload)
        self._cached_request_json = encoded
        return encoded

    def to_actor_json(self) -> str | None:
        if not (self.user_id or self.user_role or self.tenant_id or self.agent_id):
            return None
        payload: dict[str, Any] = {}
        if self.user_id is not None:
            payload["user_id"] = self.user_id
        if self.user_role is not None:
            payload["role"] = self.user_role
        if self.tenant_id is not None:
            payload["tenant_id"] = self.tenant_id
        if self.agent_id is not None:
            payload["agent_id"] = self.agent_id
        return json.dumps(payload)


_CURRENT_CONTEXT: contextvars.ContextVar[RequestContext | None] = contextvars.ContextVar(
    "zasp_firewall_request_context",
    default=None,
)


def get_request_context() -> RequestContext | None:
    """Return the active RequestContext for the current coroutine/thread, if any."""
    return _CURRENT_CONTEXT.get()


def set_request_context(ctx: RequestContext) -> contextvars.Token[RequestContext | None]:
    """Activate `ctx` for the current coroutine/thread and return a reset token."""
    return _CURRENT_CONTEXT.set(ctx)


def reset_request_context(token: contextvars.Token[RequestContext | None]) -> None:
    """Restore the previous RequestContext using the token from `set_request_context`."""
    _CURRENT_CONTEXT.reset(token)


_BYPASS_HOOKS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_bypass_hooks",
    default=False,
)


def is_bypassing_hooks() -> bool:
    """Return True when internal firewall I/O is bypassing sink hooks."""
    return _BYPASS_HOOKS.get()


@contextlib.contextmanager
def bypass_hooks() -> Iterator[None]:
    """Execute internal firewall file/network I/O without triggering sink hooks."""
    token = _BYPASS_HOOKS.set(True)
    try:
        yield
    finally:
        _BYPASS_HOOKS.reset(token)
