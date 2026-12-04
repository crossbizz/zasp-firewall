"""Composite fan-out exporter with bounded retry deduplication."""

from __future__ import annotations

from collections import deque
from typing import Any

from zasp_firewall.exporters.base import Exporter, ExportResult

MAX_DEDUP_KEYS = 128


def _batch_key(batch: dict[str, Any]) -> str | None:
    events = batch.get("events")
    if not isinstance(events, list) or not events:
        return None
    ids = [str(e.get("event_id", "")) for e in events if isinstance(e, dict)]
    if not any(ids):
        return None
    return "|".join(ids)


class CompositeExporter:
    """Fans out telemetry across multiple `Exporter` adapters without duplicating on retries."""

    name = "composite"

    def __init__(self, exporters: list[Exporter]) -> None:
        self._exporters: list[Exporter] = list(exporters)
        self._delivered_order: deque[tuple[int, str]] = deque()
        self._delivered_set: set[tuple[int, str]] = set()

    @property
    def exporters(self) -> list[Exporter]:
        return list(self._exporters)

    def _mark_delivered(self, idx: int, key: str) -> None:
        pair = (idx, key)
        if pair in self._delivered_set:
            return
        if len(self._delivered_order) >= MAX_DEDUP_KEYS:
            evicted = self._delivered_order.popleft()
            self._delivered_set.discard(evicted)
        self._delivered_order.append(pair)
        self._delivered_set.add(pair)

    def export_events(self, batch: dict[str, Any]) -> ExportResult:
        key = _batch_key(batch)
        retry_after: float | None = None
        any_retry = False
        any_ok = False
        for idx, exporter in enumerate(self._exporters):
            if key is not None and (idx, key) in self._delivered_set:
                any_ok = True
                continue
            res = exporter.export_events(batch)
            if res.status == "ok":
                any_ok = True
                if key is not None:
                    self._mark_delivered(idx, key)
            elif res.status == "retry":
                any_retry = True
                if res.retry_after_s is not None:
                    retry_after = (
                        res.retry_after_s
                        if retry_after is None
                        else max(retry_after, res.retry_after_s)
                    )
        if any_retry:
            return ExportResult(status="retry", retry_after_s=retry_after)
        return ExportResult(status="ok" if any_ok or not self._exporters else "drop")

    def export_heartbeat(self, payload: dict[str, Any]) -> ExportResult:
        return self._fanout(lambda exp: exp.export_heartbeat(payload))

    def export_inventory(self, payload: dict[str, Any]) -> ExportResult:
        return self._fanout(lambda exp: exp.export_inventory(payload))

    def close(self) -> None:
        for exporter in self._exporters:
            try:
                exporter.close()
            except Exception:
                pass

    def _fanout(self, fn: Any) -> ExportResult:
        any_retry = False
        any_ok = False
        retry_after: float | None = None
        for exporter in self._exporters:
            res: ExportResult = fn(exporter)
            if res.status == "ok":
                any_ok = True
            elif res.status == "retry":
                any_retry = True
                if res.retry_after_s is not None:
                    retry_after = (
                        res.retry_after_s
                        if retry_after is None
                        else max(retry_after, res.retry_after_s)
                    )
        if any_retry:
            return ExportResult(status="retry", retry_after_s=retry_after)
        return ExportResult(status="ok" if any_ok or not self._exporters else "drop")
