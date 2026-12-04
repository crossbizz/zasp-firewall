"""Thread-safe, bounded LLM provider/model discovery store (metadata-only, zero payloads)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

MAX_DISCOVERED_MODELS = 512


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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


class DiscoveryTracker:
    """Records observed `(provider, model)` pairs for `zasp.firewall.inventory/v1`."""

    def __init__(self, *, max_models: int = MAX_DISCOVERED_MODELS) -> None:
        self._lock = threading.Lock()
        self._max_models = max(1, max_models)
        self._models: dict[tuple[str, str], _ModelRecord] = {}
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

    def snapshot_models(self) -> list[dict[str, Any]]:
        """Return a deterministic list of discovered models."""
        with self._lock:
            items = [rec.to_dict() for rec in self._models.values()]
        return sorted(items, key=lambda x: (str(x["provider"]), str(x["model"])))

    def has_dirty_changes(self) -> bool:
        with self._lock:
            return self._dirty and bool(self._models)

    def mark_flushed(self) -> None:
        with self._lock:
            self._dirty = False

    def reset(self) -> None:
        with self._lock:
            self._models.clear()
            self._dirty = False

    def build_inventory_payload(
        self,
        *,
        instance_id: str,
        service: str,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a schema-valid `zasp.firewall.inventory/v1` document."""
        payload: dict[str, Any] = {
            "schema": "zasp.firewall.inventory/v1",
            "instance_id": instance_id,
            "service": service or "default",
            "models": self.snapshot_models(),
            "mcp_servers": [],
        }
        if agent_id is not None:
            payload["agent_id"] = agent_id
        return payload
