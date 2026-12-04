"""Task 2.7 false-positive regression tests for Python frameworks, ORM, and benign traffic."""

from __future__ import annotations

import json
import os
import sqlite3
import sqlite3.dbapi2
import subprocess
import sys
from pathlib import Path

import zasp_firewall
from zasp_firewall.hooks.db_proxy import ProxiedConnection

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_sqlite3_dbapi2_is_hooked_and_forwards_attributes() -> None:
    """Django imports `sqlite3.dbapi2`; verify its connections are proxied and forward attrs."""
    zasp_firewall.protect()
    conn = sqlite3.dbapi2.connect(":memory:")
    try:
        assert isinstance(conn, ProxiedConnection)
        conn.row_factory = sqlite3.Row
        assert conn._conn.row_factory is sqlite3.Row
        conn.isolation_level = None
        assert conn._conn.isolation_level is None
    finally:
        conn.close()


def test_python_false_positive_suite_zero_blocks_in_block_mode() -> None:
    """FastAPI (>=220 requests), Flask, and Django ORM produce zero blocks under block mode."""
    env = os.environ.copy()
    env["ZASP_FIREWALL_MODE"] = "block"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "e2e" / "false_positives" / "python_suite.py")],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"python_suite failed: {proc.stderr}\n{proc.stdout}"
    report = json.loads(proc.stdout.strip().splitlines()[-1])
    assert report["requests_total"] >= 250
    assert report["blocks"] == 0, f"Unexpected false-positive blocks: {report['blocked_cases']}"
