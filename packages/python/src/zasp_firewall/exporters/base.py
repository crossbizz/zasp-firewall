"""Exporter interface and registry for zasp-firewall telemetry adapters."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

ExportStatus = Literal["ok", "retry", "drop"]


@dataclass(frozen=True)
class ExportResult:
    """Outcome of a single exporter send operation."""

    status: ExportStatus
    retry_after_s: float | None = None
    http_status: int | None = None
    error: str | None = None


@runtime_checkable
class Exporter(Protocol):
    """Interface implemented by all telemetry transport adapters.

    Adapters:
    - `firewall_http`: Zasp firewall endpoints (`/api/v1/firewall/{events,heartbeat,inventory}`)
    - `jsonl_file`: Local newline-delimited JSON file (offline/standalone)
    - Future third adapter (`zasp_sensor_ingest`): blocked pending owner specification
      of Zasp's existing private sensor ingest path (see `progress.md` Blocked).
    """

    name: str

    def export_events(self, batch: dict[str, Any]) -> ExportResult: ...

    def export_heartbeat(self, payload: dict[str, Any]) -> ExportResult: ...

    def export_inventory(self, payload: dict[str, Any]) -> ExportResult: ...

    def close(self) -> None: ...


ExporterFactory = Callable[..., Exporter]


class ExporterRegistry:
    """Extensible registry mapping adapter names to factory callables."""

    def __init__(self) -> None:
        from zasp_firewall.exporters.http_exporter import FirewallHttpExporter
        from zasp_firewall.exporters.jsonl_exporter import JsonlFileExporter

        self._factories: dict[str, ExporterFactory] = {
            "firewall_http": lambda **kw: FirewallHttpExporter(**kw),
            "jsonl_file": lambda **kw: JsonlFileExporter(**kw),
        }

    def register(self, name: str, factory: ExporterFactory) -> None:
        key = name.strip().lower()
        if not key:
            raise ValueError("exporter adapter name must not be empty")
        self._factories[key] = factory

    def names(self) -> list[str]:
        return sorted(self._factories.keys())

    def create(self, name: str, **kwargs: Any) -> Exporter:
        key = name.strip().lower()
        factory = self._factories.get(key)
        if factory is None:
            raise KeyError(f"unknown exporter adapter: '{name}'")
        return factory(**kwargs)
