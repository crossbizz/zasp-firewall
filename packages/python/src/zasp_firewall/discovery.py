"""Thread-safe, bounded LLM model and MCP server/tool discovery store (zero payloads)."""

from __future__ import annotations

import threading
import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

MAX_DISCOVERED_MODELS = 512
MAX_DISCOVERED_MCP_SERVERS = 256
MAX_TOOLS_PER_MCP_SERVER = 512
VALID_MCP_TRANSPORTS = frozenset({"stdio", "http", "sse", "streamable_http"})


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


class DiscoveryTracker:
    """Records observed LLM models and MCP servers/tools for `zasp.firewall.inventory/v1`."""

    def __init__(
        self,
        *,
        max_models: int = MAX_DISCOVERED_MODELS,
        max_mcp_servers: int = MAX_DISCOVERED_MCP_SERVERS,
    ) -> None:
        self._lock = threading.Lock()
        self._max_models = max(1, max_models)
        self._max_mcp_servers = max(1, max_mcp_servers)
        self._models: dict[tuple[str, str], _ModelRecord] = {}
        self._mcp_servers: dict[tuple[str, str], _McpServerRecord] = {}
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

    def has_dirty_changes(self) -> bool:
        with self._lock:
            return self._dirty and (bool(self._models) or bool(self._mcp_servers))

    def mark_flushed(self) -> None:
        with self._lock:
            self._dirty = False

    def reset(self) -> None:
        with self._lock:
            self._models.clear()
            self._mcp_servers.clear()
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
