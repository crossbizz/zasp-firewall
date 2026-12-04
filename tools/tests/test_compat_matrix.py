"""Validation tests for the nightly runtime/framework compatibility matrix (Task 7.2)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from zasp_firewall.hooks.compatibility import HOOK_COMPATIBILITY_TABLE, parse_version

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "compat-matrix.yml"

REQUIRED_PYTHON_VERSIONS = ("3.10", "3.11", "3.12", "3.13")
REQUIRED_NODE_VERSIONS = ("18", "20", "22", "24")

REQUIRED_PYTHON_FAMILIES = {
    "fastapi": ("0.115", "0.135"),
    "flask": ("2.3", "3.1"),
    "django": ("5.1", "6.0"),
    "psycopg2": ("2.9",),
    "psycopg": ("3.2",),
    "asyncpg": ("0.29", "0.30"),
    "pymysql": ("1.1",),
    "openai": ("1.65", "2.0"),
    "anthropic": ("0.45", "1.0"),
    "botocore": ("1.35", "1.42"),
    "mcp": ("1.6", "1.9"),
}

REQUIRED_NODE_FAMILIES = {
    "express": ("4.21.0", "5.1.0"),
    "fastify": ("4.29.0", "5.2.0"),
    "next": ("14.2.0", "15.5.0"),
    "pg": ("8.13.0",),
    "mysql2": ("3.11.0",),
    "better-sqlite3": ("11.8.0", "13.2.0"),
    "@prisma/client": ("5.22.0", "6.19.0"),
    "openai": ("4.85.0", "7.0.0"),
    "@anthropic-ai/sdk": ("0.39.0", "1.17.0"),
    "@aws-sdk/client-bedrock-runtime": ("3.700.0", "3.1000.0"),
    "@modelcontextprotocol/sdk": ("1.6.0", "1.32.0"),
}


def _read_workflow() -> str:
    assert WORKFLOW_PATH.exists(), f"Missing compatibility matrix workflow: {WORKFLOW_PATH}"
    return WORKFLOW_PATH.read_text(encoding="utf-8")


def _extract_section(text: str, start_marker: str) -> str:
    idx = text.find(start_marker)
    assert idx != -1, f"Missing expected section {start_marker!r} in compat-matrix.yml"
    return text[idx:]


def _extract_quoted_list(block: str, key: str) -> list[str]:
    match = re.search(rf"{re.escape(key)}:\s*\[([^\]]+)\]", block)
    assert match is not None, f"Missing inline list for {key!r}"
    return [item.strip().strip("'\"") for item in match.group(1).split(",") if item.strip()]


def test_compat_workflow_structure_and_triggers() -> None:
    text = _read_workflow()
    assert "\t" not in text, "YAML must use spaces, never tabs"
    assert re.search(r"^name:\s*compat-matrix\s*$", text, re.MULTILINE)
    assert re.search(r"^\s+schedule:\s*$", text, re.MULTILINE)
    assert re.search(r"^\s+-\s*cron:\s*['\"][^'\"]+['\"]", text, re.MULTILINE)
    assert re.search(r"^\s+workflow_dispatch:\s*$", text, re.MULTILINE)
    assert re.search(r"^\s+python-compat:\s*$", text, re.MULTILINE)
    assert re.search(r"^\s+node-compat:\s*$", text, re.MULTILINE)


def test_python_matrix_versions_and_two_latest_majors_align_with_table() -> None:
    text = _read_workflow()
    py_section = _extract_section(text, "python-compat:")
    node_idx = py_section.find("node-compat:")
    if node_idx != -1:
        py_section = py_section[:node_idx]

    py_versions = _extract_quoted_list(py_section, "python-version")
    for ver in REQUIRED_PYTHON_VERSIONS:
        assert ver in py_versions, f"Python {ver} missing from compat-matrix.yml"

    # Every Python framework/driver family must appear in matrix specs and fit compat table.
    for pkg, sample_versions in REQUIRED_PYTHON_FAMILIES.items():
        assert pkg in HOOK_COMPATIBILITY_TABLE, (
            f"{pkg} missing from Python HOOK_COMPATIBILITY_TABLE"
        )
        compat = HOOK_COMPATIBILITY_TABLE[pkg]
        assert pkg in py_section or (pkg == "botocore" and "boto3" in py_section), (
            f"Python package {pkg} not exercised in python-compat matrix"
        )
        for sample in sample_versions:
            assert compat.version_range.contains(sample), (
                f"Python compat table for {pkg} ({compat.version_range.spec}) rejects {sample}"
            )

    # Confirm two distinct framework/driver tracks (prev-major & latest-major) exist in Python.
    assert "prev-major" in py_section and "latest-major" in py_section
    assert "flask>=2.3,<3.0" in py_section and "flask>=3.0,<4.0" in py_section
    assert "django>=5.0,<6.0" in py_section and "django>=6.0,<7.0" in py_section
    assert "psycopg2-binary>=2.9,<3.0" in py_section and "psycopg>=3.1,<4.0" in py_section
    assert "openai>=1.50,<2.0" in py_section and "openai>=2.0,<5.0" in py_section
    assert "anthropic>=0.40,<1.0" in py_section and "anthropic>=1.0,<4.0" in py_section
    assert "boto3" in py_section and "asyncpg" in py_section and "pymysql" in py_section
    assert "mcp" in py_section and "fastapi" in py_section and "starlette" in py_section


def test_node_matrix_versions_and_two_latest_majors_align_with_table() -> None:
    text = _read_workflow()
    node_section = _extract_section(text, "node-compat:")

    node_versions = _extract_quoted_list(node_section, "node-version")
    for ver in REQUIRED_NODE_VERSIONS:
        assert ver in node_versions, f"Node {ver} missing from compat-matrix.yml"

    assert "prev-major" in node_section and "latest-major" in node_section
    assert "express@^4" in node_section and "express@^5" in node_section
    assert "fastify@^4" in node_section and "fastify@^5" in node_section
    assert "next@^14" in node_section and "next@^15" in node_section
    assert "prisma@^5" in node_section and "prisma@^6" in node_section
    assert "pg@^8" in node_section and "mysql2@^3" in node_section
    assert "better-sqlite3@" in node_section
    assert "openai@^4" in node_section and "@anthropic-ai/sdk@" in node_section
    assert "@aws-sdk/client-bedrock-runtime@^3" in node_section
    assert "@modelcontextprotocol/sdk@^1" in node_section

    # Cross-check every Node sample version against packages/node/dist HOOK_COMPATIBILITY_TABLE.
    compat_js = (
        (REPO_ROOT / "packages" / "node" / "dist" / "hooks" / "compatibility.js").resolve().as_uri()
    )
    script = (
        f"import {{ HOOK_COMPATIBILITY_TABLE, isVersionInRange }} from {json.dumps(compat_js)};"
        f"const checks = {json.dumps(REQUIRED_NODE_FAMILIES)};"
        "const errors = [];"
        "for (const [pkg, versions] of Object.entries(checks)) {"
        "  const entry = HOOK_COMPATIBILITY_TABLE[pkg];"
        "  if (!entry) { errors.push(`missing:${pkg}`); continue; }"
        "  for (const v of versions) {"
        "    if (!isVersionInRange(v, entry.versionRange)) {"
        "      errors.push(`out_of_range:${pkg}:${v}:${entry.versionRange.spec}`);"
        "    }"
        "  }"
        "}"
        "console.log(JSON.stringify({ errors }));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["errors"] == [], f"Node HOOK_COMPATIBILITY_TABLE mismatches: {data['errors']}"


def test_local_runtimes_satisfy_supported_ranges() -> None:
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    parsed_py = parse_version(py_ver)
    assert parsed_py is not None
    assert (3, 10, 0) <= parsed_py < (4, 0, 0), f"Unexpected local Python version: {py_ver}"

    node_proc = subprocess.run(["node", "-v"], capture_output=True, text=True, check=True)
    parsed_node = parse_version(node_proc.stdout.strip().lstrip("v"))
    assert parsed_node is not None
    assert (18, 0, 0) <= parsed_node < (25, 0, 0), (
        f"Unexpected local Node version: {node_proc.stdout.strip()}"
    )
