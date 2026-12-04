"""Validation tests for spec/ JSON Schemas against requirements doc examples."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from spec.validator import (
    SCHEMA_NAMES,
    load_schema,
    validate_document,
    validate_schema_definition,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIREMENTS_DOC = REPO_ROOT / "docs" / "zasp-platform-api-requirements.md"

SCHEMA_ID_TO_NAME = {
    "zasp.firewall.events/v1": "events",
    "zasp.firewall.heartbeat/v1": "heartbeat",
    "zasp.firewall.inventory/v1": "inventory",
    "zasp.firewall.config/v1": "config",
}


def _extract_json_examples(doc_path: Path) -> list[dict]:
    text = doc_path.read_text(encoding="utf-8")
    blocks = re.findall(r"```json\s*\n(.*?)\n```", text, flags=re.DOTALL)
    return [json.loads(block) for block in blocks]


@pytest.mark.parametrize("name", SCHEMA_NAMES)
def test_schema_is_valid_draft_2020_12(name: str) -> None:
    schema = load_schema(name)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    validate_schema_definition(name)


def test_all_requirements_doc_examples_pass_schemas() -> None:
    examples = _extract_json_examples(REQUIREMENTS_DOC)
    assert len(examples) == 4

    seen_names: set[str] = set()
    for doc in examples:
        schema_id = doc.get("schema")
        assert schema_id in SCHEMA_ID_TO_NAME, f"Unexpected example schema id: {schema_id}"
        name = SCHEMA_ID_TO_NAME[schema_id]
        seen_names.add(name)
        errors = validate_document(name, doc)
        assert errors == [], f"{name} example failed validation: {errors}"

    assert seen_names == set(SCHEMA_NAMES)


def test_events_rejects_evidence_in_metadata_only_mode() -> None:
    examples = {
        SCHEMA_ID_TO_NAME[doc["schema"]]: doc for doc in _extract_json_examples(REQUIREMENTS_DOC)
    }
    events_doc = examples["events"]
    assert validate_document("events", events_doc, reporting_mode="full") == []
    errors = validate_document("events", events_doc, reporting_mode="metadata_only")
    assert len(errors) == 1
    assert "metadata_only" in errors[0]


def test_events_rejects_invalid_action_and_oversized_snippet() -> None:
    bad_event = {
        "schema": "zasp.firewall.events/v1",
        "instance_id": "inst-1",
        "events": [
            {
                "event_id": "0193a7c2-0000-7000-8000-000000000001",
                "at": "2026-12-03T14:40:00.123Z",
                "rule_id": "sql_injection",
                "category": "injection",
                "severity": "critical",
                "action": "destroy",
                "sink": {"kind": "sql", "package": "psycopg2", "operation": "cursor.execute"},
                "payload": {"bytes": 42, "sha256": "a" * 64},
                "evidence": {"snippet": "x" * 200, "truncated": False},
            }
        ],
    }
    errors = validate_document("events", bad_event)
    assert len(errors) >= 2


def test_inventory_rejects_stdio_args_or_env_leakage() -> None:
    leaky = {
        "schema": "zasp.firewall.inventory/v1",
        "instance_id": "inst-1",
        "service": "checkout",
        "models": [],
        "mcp_servers": [
            {
                "identity": "shell-mcp",
                "transport": "stdio",
                "tools": ["exec_shell"],
                "args": ["--secret-token=abc"],
            }
        ],
    }
    errors = validate_document("inventory", leaky)
    assert len(errors) >= 1


def test_config_rejects_invalid_mode() -> None:
    bad_cfg = {
        "schema": "zasp.firewall.config/v1",
        "version": 1,
        "enabled": True,
        "default_mode": "yolo",
        "rules": {},
    }
    errors = validate_document("config", bad_cfg)
    assert len(errors) >= 1


def test_unknown_fields_are_tolerated_for_forward_compatibility() -> None:
    examples = {
        SCHEMA_ID_TO_NAME[doc["schema"]]: doc for doc in _extract_json_examples(REQUIREMENTS_DOC)
    }
    for name, doc in examples.items():
        extended = dict(doc)
        extended["future_extension_field"] = {"v": 2}
        assert validate_document(name, extended) == []
