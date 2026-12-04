"""Local JSON-Lines (NDJSON) file exporter for offline / standalone deployments."""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import bypass_hooks
from zasp_firewall.exporters.base import ExportResult


def _strip_metadata_only_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    """Ensure `evidence` is never emitted in `metadata_only` mode."""
    cleaned = dict(payload)
    events = cleaned.get("events")
    if isinstance(events, list):
        safe_events: list[Any] = []
        for item in events:
            if isinstance(item, dict) and "evidence" in item:
                copy = dict(item)
                copy.pop("evidence", None)
                safe_events.append(copy)
            else:
                safe_events.append(item)
        cleaned["events"] = safe_events
    return cleaned


class JsonlFileExporter:
    """Appends schema-valid `events.v1`, `heartbeat.v1`, and `inventory.v1` JSON lines."""

    name = "jsonl_file"

    def __init__(
        self,
        file_path: str | Path,
        *,
        metadata_only: bool = True,
        token_to_redact: str | None = None,
    ) -> None:
        self._path = Path(file_path)
        self._metadata_only = metadata_only
        self._token_to_redact = token_to_redact
        self._lock = threading.Lock()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    def _reset_after_fork(self) -> None:
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def export_events(self, batch: dict[str, Any]) -> ExportResult:
        payload = _strip_metadata_only_evidence(batch) if self._metadata_only else dict(batch)
        return self._write_record("events", payload)

    def export_heartbeat(self, payload: dict[str, Any]) -> ExportResult:
        return self._write_record("heartbeat", dict(payload))

    def export_inventory(self, payload: dict[str, Any]) -> ExportResult:
        return self._write_record("inventory", dict(payload))

    def close(self) -> None:
        return None

    def _write_record(self, kind: str, payload: dict[str, Any]) -> ExportResult:
        record = {"kind": kind, **payload}
        line = json.dumps(record, separators=(",", ":"))
        if self._token_to_redact and self._token_to_redact in line:
            line = line.replace(self._token_to_redact, "[REDACTED_TOKEN]")
        try:
            with self._lock:
                with bypass_hooks():
                    if self._path.parent and str(self._path.parent) not in {"", "."}:
                        self._path.parent.mkdir(parents=True, exist_ok=True)
                    with open(self._path, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
            return ExportResult(status="ok")
        except OSError as exc:
            log_safe(
                logging.WARNING,
                f"zasp-firewall jsonl exporter write error: {type(exc).__name__}",
                token=self._token_to_redact,
            )
            return ExportResult(status="retry", error=type(exc).__name__)
