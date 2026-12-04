"""Validation helpers for Zasp firewall JSON Schemas (Draft 2020-12)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SPEC_DIR = Path(__file__).resolve().parent

SCHEMA_FILES: dict[str, str] = {
    "events": "events.v1.schema.json",
    "heartbeat": "heartbeat.v1.schema.json",
    "inventory": "inventory.v1.schema.json",
    "config": "config.v1.schema.json",
}

SCHEMA_NAMES: tuple[str, ...] = tuple(SCHEMA_FILES.keys())


@lru_cache(maxsize=8)
def load_schema(name: str) -> dict[str, Any]:
    """Load one of the named firewall JSON Schemas."""
    if name not in SCHEMA_FILES:
        raise KeyError(f"Unknown schema name: {name!r}")
    path = SPEC_DIR / SCHEMA_FILES[name]
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Schema {path} must be a JSON object")
    return data


def validate_schema_definition(name: str) -> None:
    """Validate that the JSON Schema document itself conforms to Draft 2020-12."""
    Draft202012Validator.check_schema(load_schema(name))


def validate_document(
    name: str,
    document: Any,
    *,
    reporting_mode: str | None = None,
) -> list[str]:
    """Validate a JSON document against a named schema and return error strings."""
    validator = Draft202012Validator(load_schema(name))
    errors = [
        f"{'.'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    ]

    if (
        name == "events"
        and reporting_mode == "metadata_only"
        and isinstance(document, dict)
        and isinstance(document.get("events"), list)
    ):
        for idx, event in enumerate(document["events"]):
            if isinstance(event, dict) and event.get("evidence") is not None:
                errors.append(
                    f"events.{idx}.evidence: evidence snippet is forbidden in metadata_only mode"
                )
    return errors
