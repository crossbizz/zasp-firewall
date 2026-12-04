"""Corpus loading and schema validation across .jsonl and .json layouts."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

CORPUS_DIR = Path(__file__).resolve().parent


@lru_cache(maxsize=2)
def _case_validator() -> Draft202012Validator:
    schema = json.loads((CORPUS_DIR / "case.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_case(case: Any) -> list[str]:
    """Validate a single corpus case dict against corpus/case.schema.json."""
    validator = _case_validator()
    return [
        f"{'.'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(case), key=lambda e: list(e.absolute_path))
    ]


def _load_file(path: Path) -> list[dict[str, Any]]:
    if path.suffix == ".jsonl":
        cases: list[dict[str, Any]] = []
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: expected JSON object")
            cases.append(obj)
        return cases

    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("cases"), list):
            return [item for item in data["cases"] if isinstance(item, dict)]
        return [data]
    raise ValueError(f"{path}: unsupported corpus JSON structure")


def _matches_rule_filter(case_rule: Any, rules_filter: set[str] | None) -> bool:
    if rules_filter is None:
        return True
    if not isinstance(case_rule, str):
        return False
    if case_rule in rules_filter:
        return True
    if "guardrails" in rules_filter and case_rule.startswith(("pii.", "secret.", "injection.")):
        return True
    if "mcp" in rules_filter and (case_rule == "mcp" or case_rule.startswith("mcp.")):
        return True
    return False


def load_corpus_dir(
    directory: Path,
    *,
    rules_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Recursively load all .jsonl and .json corpus cases under directory."""
    if not directory.exists():
        raise FileNotFoundError(f"Corpus directory not found: {directory}")

    cases: list[dict[str, Any]] = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        if path.name.endswith(".schema.json"):
            continue
        if path.suffix not in {".jsonl", ".json"}:
            continue
        if "tests" in path.parts:
            continue
        for case in _load_file(path):
            if _matches_rule_filter(case.get("rule"), rules_filter):
                cases.append(case)
    return cases
