"""Tests for release workflows, provenance, package manifests, and quickstart (Task 7.6)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import tomllib

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
QUICKSTART_DOC = REPO_ROOT / "docs" / "quickstart.md"
PYPROJECT_PATH = REPO_ROOT / "packages" / "python" / "pyproject.toml"
NODE_PKG_PATH = REPO_ROOT / "packages" / "node" / "package.json"
NODE_ML_PKG_PATH = REPO_ROOT / "packages" / "node-ml" / "package.json"


def test_release_workflow_has_wheels_npm_and_signed_provenance() -> None:
    assert RELEASE_WORKFLOW.exists(), f"Missing release workflow: {RELEASE_WORKFLOW}"
    text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "\t" not in text, "YAML must use spaces, never tabs"
    assert re.search(r"^name:\s*release\s*$", text, re.MULTILINE)
    assert "v*" in text and "workflow_dispatch" in text

    # OIDC & artifact provenance permissions
    assert "id-token: write" in text
    assert "attestations: write" in text

    # Python wheel matrix across Linux glibc/musl, macOS, Windows + sdist
    assert "PyO3/maturin-action" in text
    assert "manylinux" in text and "musllinux" in text
    assert "macos" in text and "windows" in text
    assert "sdist" in text
    assert "pypa/gh-action-pypi-publish@release/v1" in text
    assert "attestations: true" in text
    assert "actions/attest-build-provenance" in text

    # npm publish with signed provenance for both @zasp/firewall and @zasp/firewall-ml
    assert "packages/node" in text and "packages/node-ml" in text
    assert "npm publish --provenance --access public" in text


def test_python_and_node_package_manifests_ready_for_release() -> None:
    py = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    proj = py["project"]
    assert proj["name"] == "zasp-firewall"
    assert proj["dependencies"] == []
    assert proj["scripts"]["zasp-firewall"] == "zasp_firewall.cli:main"
    assert "Repository" in proj.get("urls", {})

    node_pkg = json.loads(NODE_PKG_PATH.read_text(encoding="utf-8"))
    assert node_pkg["name"] == "@zasp/firewall"
    assert node_pkg["license"] == "Apache-2.0"
    assert "dist" in node_pkg["files"]
    assert not node_pkg.get("dependencies"), "@zasp/firewall must ship with zero runtime deps"
    assert node_pkg["publishConfig"]["access"] == "public"
    assert node_pkg["publishConfig"]["provenance"] is True
    assert "crossbizz/zasp-firewall" in node_pkg["repository"]["url"]

    node_ml_pkg = json.loads(NODE_ML_PKG_PATH.read_text(encoding="utf-8"))
    assert node_ml_pkg["name"] == "@zasp/firewall-ml"
    assert node_ml_pkg["license"] == "Apache-2.0"
    assert "dist" in node_ml_pkg["files"] and "model" in node_ml_pkg["files"]
    assert node_ml_pkg["publishConfig"]["access"] == "public"
    assert node_ml_pkg["publishConfig"]["provenance"] is True
    assert "crossbizz/zasp-firewall" in node_ml_pkg["repository"]["url"]


def test_quickstart_documentation_covers_python_and_node_3_step_flows() -> None:
    assert QUICKSTART_DOC.exists(), f"Missing quickstart doc: {QUICKSTART_DOC}"
    doc = QUICKSTART_DOC.read_text(encoding="utf-8")

    # Python 3-step quickstart
    assert "pip install zasp-firewall" in doc
    assert "zasp_firewall.protect()" in doc
    assert "zasp-firewall run --" in doc
    assert "zasp-firewall doctor" in doc

    # Node 3-step quickstart
    assert "npm install @zasp/firewall" in doc
    assert "node --import @zasp/firewall/register" in doc
    assert "npx zasp-firewall doctor" in doc

    # First blocked attack (403) + optional Zasp/policy config
    assert "403" in doc
    assert "ZASP_URL" in doc and "ZASP_TOKEN" in doc
    assert "zasp-firewall.toml" in doc
