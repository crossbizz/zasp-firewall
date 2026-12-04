"""Thread-safe, bounded LLM model and MCP server/tool discovery store (zero payloads)."""

from __future__ import annotations

import re
import threading
import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

MAX_DISCOVERED_MODELS = 512
MAX_DISCOVERED_MCP_SERVERS = 256
MAX_TOOLS_PER_MCP_SERVER = 512
MAX_DISCOVERED_ROUTES = 500
MAX_ROUTE_LENGTH = 160
VALID_MCP_TRANSPORTS = frozenset({"stdio", "http", "sse", "streamable_http"})

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_UNSAFE_SEGMENT_RE = re.compile(r"[=\s@%\"'<>\\`]")


def _is_template_segment(seg: str) -> bool:
    return (
        seg == "*"
        or (seg.startswith(":") and len(seg) > 1)
        or (seg.startswith("{") and seg.endswith("}") and len(seg) > 2)
        or (seg.startswith("<") and seg.endswith(">") and len(seg) > 2)
        or (seg.startswith("[") and seg.endswith("]") and len(seg) > 2)
    )


def normalize_route_path(route: str | None, *, is_template: bool = False) -> str:
    """Normalize an observed HTTP route path, stripping queries and high-cardinality IDs."""
    raw = str(route or "").strip()
    if not raw:
        return ""
    q_idx = raw.find("?")
    if q_idx >= 0:
        raw = raw[:q_idx]
    h_idx = raw.find("#")
    if h_idx >= 0:
        raw = raw[:h_idx]
    raw = raw.strip()
    if not raw:
        return ""
    if not raw.startswith("/"):
        raw = f"/{raw}"
    segments = [seg for seg in raw.split("/") if seg]
    if not segments:
        return "/"
    normalized: list[str] = []
    for seg in segments:
        if _is_template_segment(seg):
            normalized.append(seg)
            continue
        if is_template:
            if len(seg) > 40 or _UNSAFE_SEGMENT_RE.search(seg):
                normalized.append(":param")
            else:
                normalized.append(seg)
            continue
        if seg.isdigit() or _UUID_RE.match(seg) or _LONG_HEX_RE.match(seg):
            normalized.append(":id")
        elif len(seg) > 40 or _UNSAFE_SEGMENT_RE.search(seg) or ":" in seg:
            normalized.append(":param")
        else:
            normalized.append(seg)
    result = "/" + "/".join(normalized)
    if len(result) > MAX_ROUTE_LENGTH:
        result = result[:MAX_ROUTE_LENGTH]
    return result


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_mcp_transport(transport: str | None) -> str:
    raw = str(transport or "stdio").strip().lower()
    return raw if raw in VALID_MCP_TRANSPORTS else "stdio"


def _sanitize_mcp_identity(identity: str | None, transport: str) -> str:
    """Ensure stdio records ONLY executable base name and HTTP records ONLY host[:port]."""
    raw = str(identity or "").strip()
    if not raw:
        return ""
    if transport == "stdio":
        first_token = raw.split()[0]
        normalized = first_token.replace("\\", "/")
        return normalized.rsplit("/", 1)[-1].strip()
    if "://" in raw or "/" in raw or "?" in raw or "@" in raw:
        candidate = raw if "://" in raw else f"http://{raw}"
        try:
            parsed = urllib.parse.urlsplit(candidate)
            if parsed.hostname:
                host = (
                    f"[{parsed.hostname}]"
                    if ":" in parsed.hostname and not parsed.hostname.startswith("[")
                    else parsed.hostname
                )
                return f"{host}:{parsed.port}" if parsed.port is not None else host
        except Exception:
            return ""
    return raw


@dataclass
class _ModelRecord:
    provider: str
    model: str
    call_count: int
    first_seen_at: str
    last_seen_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "call_count": self.call_count,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


@dataclass
class _McpServerRecord:
    identity: str
    transport: str
    first_seen_at: str
    last_seen_at: str
    tools: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        # Strictly schema-compliant: NEVER includes `args`, `arguments`, or `env`.
        return {
            "identity": self.identity,
            "transport": self.transport,
            "tools": sorted(self.tools),
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


@dataclass
class _RouteRecord:
    method: str
    route: str
    first_seen_at: str
    last_seen_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "route": self.route,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


class DiscoveryTracker:
    """Records observed LLM models, MCP servers/tools, and HTTP routes for inventory/v1."""

    def __init__(
        self,
        *,
        max_models: int = MAX_DISCOVERED_MODELS,
        max_mcp_servers: int = MAX_DISCOVERED_MCP_SERVERS,
        max_routes: int = MAX_DISCOVERED_ROUTES,
    ) -> None:
        self._lock = threading.Lock()
        self._max_models = max(1, max_models)
        self._max_mcp_servers = max(1, max_mcp_servers)
        self._max_routes = max(1, max_routes)
        self._models: dict[tuple[str, str], _ModelRecord] = {}
        self._mcp_servers: dict[tuple[str, str], _McpServerRecord] = {}
        self._routes: dict[tuple[str, str], _RouteRecord] = {}
        self._seen_route_keys: set[tuple[str, str]] = set()
        self._routes_full = False
        self._dirty = False

    def reset_lock_after_fork(self) -> None:
        """Recreate lock after `os.fork()` to prevent child deadlocks."""
        self._lock = threading.Lock()

    def record_model_call(self, provider: str | None, model: str | None) -> None:
        """Record one observed LLM call. Never stores prompt text, secrets, or keys."""
        if not provider or not model:
            return
        prov = str(provider).strip()
        mod = str(model).strip()
        if not prov or not mod:
            return
        now = _utc_now_iso()
        key = (prov, mod)
        with self._lock:
            existing = self._models.get(key)
            if existing is not None:
                existing.call_count += 1
                existing.last_seen_at = now
            elif len(self._models) < self._max_models:
                self._models[key] = _ModelRecord(
                    provider=prov,
                    model=mod,
                    call_count=1,
                    first_seen_at=now,
                    last_seen_at=now,
                )
            self._dirty = True

    def record_mcp_server(
        self,
        identity: str | None,
        *,
        transport: str = "stdio",
        tools: Iterable[str] | None = None,
    ) -> None:
        """Record an observed MCP server and tool names (NEVER CLI args, env, or tool args)."""
        norm_transport = _normalize_mcp_transport(transport)
        clean_id = _sanitize_mcp_identity(identity, norm_transport)
        if not clean_id:
            return
        clean_tools = [str(t).strip() for t in (tools or ()) if isinstance(t, str) and t.strip()]
        now = _utc_now_iso()
        key = (clean_id, norm_transport)
        with self._lock:
            existing = self._mcp_servers.get(key)
            if existing is not None:
                existing.last_seen_at = now
                for tool_name in clean_tools:
                    if len(existing.tools) < MAX_TOOLS_PER_MCP_SERVER:
                        existing.tools.add(tool_name)
                self._dirty = True
            elif len(self._mcp_servers) < self._max_mcp_servers:
                rec = _McpServerRecord(
                    identity=clean_id,
                    transport=norm_transport,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                for tool_name in clean_tools[:MAX_TOOLS_PER_MCP_SERVER]:
                    rec.tools.add(tool_name)
                self._mcp_servers[key] = rec
                self._dirty = True

    def record_route(
        self,
        method: str | None,
        route: str | None,
        *,
        is_template: bool = False,
    ) -> None:
        """Record an observed HTTP `(method, route)` with O(1) lock-free steady-state fast path."""
        if not route or not method or self._routes_full:
            return
        fast_key = (method, route)
        if fast_key in self._seen_route_keys:
            return
        norm_method = str(method).strip().upper()
        norm_route = normalize_route_path(route, is_template=is_template)
        if not norm_method or not norm_route:
            return
        canon_key = (norm_method, norm_route)
        if canon_key in self._seen_route_keys:
            if len(self._seen_route_keys) < self._max_routes * 4:
                self._seen_route_keys.add(fast_key)
            return
        now = _utc_now_iso()
        with self._lock:
            if canon_key not in self._routes:
                if len(self._routes) >= self._max_routes:
                    self._routes_full = True
                    return
                self._routes[canon_key] = _RouteRecord(
                    method=norm_method,
                    route=norm_route,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                self._dirty = True
                if len(self._routes) >= self._max_routes:
                    self._routes_full = True
            if len(self._seen_route_keys) < self._max_routes * 4:
                self._seen_route_keys.add(fast_key)
                self._seen_route_keys.add(canon_key)

    def snapshot_models(self) -> list[dict[str, Any]]:
        """Return a deterministic list of discovered models."""
        with self._lock:
            items = [rec.to_dict() for rec in self._models.values()]
        return sorted(items, key=lambda x: (str(x["provider"]), str(x["model"])))

    def snapshot_mcp_servers(self) -> list[dict[str, Any]]:
        """Return a deterministic list of discovered MCP servers and tool names."""
        with self._lock:
            items = [rec.to_dict() for rec in self._mcp_servers.values()]
        return sorted(items, key=lambda x: (str(x["identity"]), str(x["transport"])))

    def snapshot_routes(self) -> list[dict[str, Any]]:
        """Return a deterministic list of observed HTTP routes."""
        with self._lock:
            items = [rec.to_dict() for rec in self._routes.values()]
        return sorted(items, key=lambda x: (str(x["route"]), str(x["method"])))

    def has_dirty_changes(self) -> bool:
        with self._lock:
            return self._dirty and (
                bool(self._models) or bool(self._mcp_servers) or bool(self._routes)
            )

    def mark_flushed(self) -> None:
        with self._lock:
            self._dirty = False

    def reset(self) -> None:
        with self._lock:
            self._models.clear()
            self._mcp_servers.clear()
            self._routes.clear()
            self._seen_route_keys.clear()
            self._routes_full = False
            self._dirty = False

    def build_inventory_payload(
        self,
        *,
        instance_id: str,
        service: str,
        agent_id: str | None = None,
        hooks: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Build a schema-valid `zasp.firewall.inventory/v1` document."""
        payload: dict[str, Any] = {
            "schema": "zasp.firewall.inventory/v1",
            "instance_id": instance_id,
            "service": service or "default",
            "models": self.snapshot_models(),
            "mcp_servers": self.snapshot_mcp_servers(),
            "routes": self.snapshot_routes(),
        }
        if agent_id is not None:
            payload["agent_id"] = agent_id
        if hooks is not None:
            payload["hooks"] = [
                {
                    "package": str(h["package"]),
                    "version": str(h.get("version", "")),
                    "state": str(h["state"]),
                }
                for h in hooks
            ]
        return payload
