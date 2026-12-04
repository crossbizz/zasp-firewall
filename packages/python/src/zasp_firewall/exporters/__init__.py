"""Pluggable telemetry exporters for zasp-firewall."""

from __future__ import annotations

from typing import TYPE_CHECKING

from zasp_firewall.exporters.base import Exporter, ExporterRegistry, ExportResult, ExportStatus
from zasp_firewall.exporters.composite import CompositeExporter
from zasp_firewall.exporters.http_exporter import FirewallHttpExporter
from zasp_firewall.exporters.jsonl_exporter import JsonlFileExporter

if TYPE_CHECKING:
    from zasp_firewall.config import AgentConfig


def build_default_exporter(
    config: AgentConfig,
    *,
    reporting_file_path: str | None = None,
    timeout_s: float = 5.0,
) -> Exporter | None:
    """Construct the active exporter(s) from env and policy configuration."""
    if config.disabled:
        return None
    adapters: list[Exporter] = []
    if config.zasp_url and config.zasp_token:
        adapters.append(
            FirewallHttpExporter(
                base_url=config.zasp_url,
                token=config.zasp_token,
                timeout_s=timeout_s,
            )
        )
    file_path = reporting_file_path or config.log_file
    if file_path:
        adapters.append(
            JsonlFileExporter(
                file_path=file_path,
                metadata_only=True,
                token_to_redact=config.zasp_token,
            )
        )
    if not adapters:
        return None
    if len(adapters) == 1:
        return adapters[0]
    return CompositeExporter(adapters)


__all__ = [
    "CompositeExporter",
    "Exporter",
    "ExporterRegistry",
    "ExportResult",
    "ExportStatus",
    "FirewallHttpExporter",
    "JsonlFileExporter",
    "build_default_exporter",
]
