"""Shared types and helpers for evaluation gates."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class GateResult:
    """Standard result returned by every gate."""

    id: str
    enabled: bool
    passed: bool
    metrics: dict[str, dict[str, Any]] = field(default_factory=dict)
    worst_cases: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "enabled": self.enabled,
            "passed": self.passed,
            "metrics": self.metrics,
            "worst_cases": self.worst_cases[:5],
        }
        if self.details:
            payload["details"] = self.details[:10]
        return payload


@dataclass
class CommandResult:
    """Outcome of a subprocess invocation."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def combined(self) -> str:
        return f"{self.stdout}\n{self.stderr}".strip()


def repo_root() -> Path:
    """Return the repository root directory."""
    return Path(__file__).resolve().parents[2]


def python_executable() -> str:
    """Return the active Python executable path."""
    return sys.executable


def load_json(path: Path) -> dict[str, Any]:
    """Load a UTF-8 JSON object from disk."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def run_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> CommandResult:
    """Run a command without shell interpolation and capture output."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    resolved = [shutil.which(cmd[0]) or cmd[0], *cmd[1:]] if cmd else cmd
    proc = subprocess.run(
        resolved,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
