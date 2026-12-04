"""Version-ranged hook compatibility table for Python drivers, frameworks, and stdlib sinks."""

from __future__ import annotations

import importlib.metadata
import logging
import re
import sys
import types
from dataclasses import dataclass
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.runtime import get_runtime

_VERSION_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version(raw: str | None) -> tuple[int, int, int] | None:
    """Extract a `(major, minor, patch)` tuple from PEP 440 / semver / driver version strings."""
    if not raw or not isinstance(raw, str):
        return None
    match = _VERSION_RE.search(raw.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


@dataclass(frozen=True)
class VersionRange:
    """Inclusive lower bound and exclusive upper bound semantic version range."""

    min_inclusive: tuple[int, int, int]
    max_exclusive: tuple[int, int, int]
    spec: str

    def contains(self, version_str: str | None) -> bool:
        parsed = parse_version(version_str)
        if parsed is None:
            return False
        return self.min_inclusive <= parsed < self.max_exclusive


@dataclass(frozen=True)
class HookCompatibility:
    """Compatibility entry describing supported versions for one Python sink or framework."""

    package: str
    kind: str
    version_range: VersionRange
    dist_names: tuple[str, ...] = ()
    stdlib: bool = False


_PYTHON_STDLIB_RANGE = VersionRange((3, 10, 0), (4, 0, 0), ">=3.10.0,<4.0.0")

HOOK_COMPATIBILITY_TABLE: dict[str, HookCompatibility] = {
    "sqlite3": HookCompatibility("sqlite3", "sql", _PYTHON_STDLIB_RANGE, stdlib=True),
    "subprocess": HookCompatibility("subprocess", "shell", _PYTHON_STDLIB_RANGE, stdlib=True),
    "os": HookCompatibility("os", "shell", _PYTHON_STDLIB_RANGE, stdlib=True),
    "file_open": HookCompatibility("file_open", "path", _PYTHON_STDLIB_RANGE, stdlib=True),
    "socket": HookCompatibility("socket", "ssrf", _PYTHON_STDLIB_RANGE, stdlib=True),
    "dns": HookCompatibility("dns", "ssrf", _PYTHON_STDLIB_RANGE, stdlib=True),
    "psycopg2": HookCompatibility(
        "psycopg2",
        "sql",
        VersionRange((2, 8, 0), (3, 0, 0), ">=2.8.0,<3.0.0"),
        dist_names=("psycopg2", "psycopg2-binary"),
    ),
    "psycopg": HookCompatibility(
        "psycopg",
        "sql",
        VersionRange((3, 1, 0), (4, 0, 0), ">=3.1.0,<4.0.0"),
        dist_names=("psycopg", "psycopg-binary"),
    ),
    "asyncpg": HookCompatibility(
        "asyncpg",
        "sql",
        VersionRange((0, 27, 0), (1, 0, 0), ">=0.27.0,<1.0.0"),
        dist_names=("asyncpg",),
    ),
    "pymysql": HookCompatibility(
        "pymysql",
        "sql",
        VersionRange((1, 0, 0), (2, 0, 0), ">=1.0.0,<2.0.0"),
        dist_names=("PyMySQL", "pymysql"),
    ),
    "pymongo": HookCompatibility(
        "pymongo",
        "nosql",
        VersionRange((4, 0, 0), (5, 0, 0), ">=4.0.0,<5.0.0"),
        dist_names=("pymongo",),
    ),
    "motor": HookCompatibility(
        "motor",
        "nosql",
        VersionRange((3, 0, 0), (4, 0, 0), ">=3.0.0,<4.0.0"),
        dist_names=("motor",),
    ),
    "fastapi": HookCompatibility(
        "fastapi",
        "middleware",
        VersionRange((0, 100, 0), (1, 0, 0), ">=0.100.0,<1.0.0"),
        dist_names=("fastapi",),
    ),
    "flask": HookCompatibility(
        "flask",
        "middleware",
        VersionRange((2, 0, 0), (4, 0, 0), ">=2.0.0,<4.0.0"),
        dist_names=("Flask", "flask"),
    ),
    "django": HookCompatibility(
        "django",
        "middleware",
        VersionRange((4, 2, 0), (7, 0, 0), ">=4.2.0,<7.0.0"),
        dist_names=("Django", "django"),
    ),
    "openai": HookCompatibility(
        "openai",
        "llm",
        VersionRange((1, 0, 0), (5, 0, 0), ">=1.0.0,<5.0.0"),
        dist_names=("openai",),
    ),
    "anthropic": HookCompatibility(
        "anthropic",
        "llm",
        VersionRange((0, 20, 0), (4, 0, 0), ">=0.20.0,<4.0.0"),
        dist_names=("anthropic",),
    ),
    "mcp": HookCompatibility(
        "mcp",
        "mcp",
        VersionRange((1, 0, 0), (4, 0, 0), ">=1.0.0,<4.0.0"),
        dist_names=("mcp",),
    ),
    "botocore": HookCompatibility(
        "botocore",
        "llm",
        VersionRange((1, 34, 0), (2, 0, 0), ">=1.34.0,<2.0.0"),
        dist_names=("botocore",),
    ),
    "google-genai": HookCompatibility(
        "google-genai",
        "llm",
        VersionRange((0, 1, 0), (5, 0, 0), ">=0.1.0,<5.0.0"),
        dist_names=("google-genai",),
    ),
    "mistralai": HookCompatibility(
        "mistralai",
        "llm",
        VersionRange((1, 0, 0), (5, 0, 0), ">=1.0.0,<5.0.0"),
        dist_names=("mistralai",),
    ),
    "langchain-core": HookCompatibility(
        "langchain-core",
        "mcp",
        VersionRange((0, 1, 0), (3, 0, 0), ">=0.1.0,<3.0.0"),
        dist_names=("langchain-core",),
    ),
}


def _extract_attr_version(obj: Any) -> str | None:
    if obj is None:
        return None
    raw_dict = getattr(obj, "__dict__", None)
    for attr in ("__version__", "VERSION"):
        if isinstance(raw_dict, dict):
            val = raw_dict.get(attr)
        else:
            val = getattr(obj, attr, None)
        if isinstance(val, str) and parse_version(val) is not None:
            return val
        if isinstance(val, tuple) and val and all(isinstance(x, int) for x in val[:3]):
            parts = list(val[:3])
            while len(parts) < 3:
                parts.append(0)
            return f"{parts[0]}.{parts[1]}.{parts[2]}"
    return None


def detect_module_version(
    package: str,
    module: types.ModuleType | None = None,
) -> str | None:
    """Detect the installed or synthetic module version for `package`."""
    entry = HOOK_COMPATIBILITY_TABLE.get(package)
    if entry is not None and entry.stdlib:
        override = _extract_attr_version(module)
        if override is not None:
            return override
        vi = sys.version_info
        return f"{vi.major}.{vi.minor}.{vi.micro}"

    top_mod = sys.modules.get(package)
    # If caller passed a synthetic/mock module (not the real loaded package), respect its version.
    if module is not None and module is not top_mod:
        mod_name = getattr(module, "__name__", "")
        if not (isinstance(mod_name, str) and mod_name.startswith(f"{package}.")):
            synthetic_ver = _extract_attr_version(module)
            if synthetic_ver is not None:
                return synthetic_ver

    # Prefer authoritative package metadata (avoids pymysql fake __version__ and Flask warnings).
    dist_candidates = entry.dist_names if entry is not None else (package,)
    for dist in dist_candidates:
        try:
            ver = importlib.metadata.version(dist)
            if ver:
                return ver
        except importlib.metadata.PackageNotFoundError:
            continue

    mod_ver = _extract_attr_version(module)
    if mod_ver is not None:
        return mod_ver

    if top_mod is not None and top_mod is not module:
        top_ver = _extract_attr_version(top_mod)
        if top_ver is not None:
            return top_ver

    return None


def check_hook_compatibility(
    package: str,
    module: types.ModuleType | None = None,
) -> tuple[bool, str]:
    """Check whether `package`'s detected version is inside its supported hook range.

    If unsupported or unknown, records `state='unsupported_version'` on the runtime,
    logs a warning, and returns `(False, detected_version)` so the caller skips hooking.
    """
    runtime = get_runtime()
    entry = HOOK_COMPATIBILITY_TABLE.get(package)
    detected = detect_module_version(package, module)
    version_label = detected or "unknown"

    if entry is None:
        runtime.record_hook_status(
            package,
            version=version_label,
            state="unsupported_version",
        )
        log_safe(
            logging.WARNING,
            f"zasp-firewall leaving {package} ({version_label}) unhooked: not in hook table",
            token=runtime.config.zasp_token,
        )
        return (False, version_label)

    if not entry.version_range.contains(detected):
        runtime.record_hook_status(
            package,
            version=version_label,
            state="unsupported_version",
            supported_range=entry.version_range.spec,
        )
        log_safe(
            logging.WARNING,
            f"zasp-firewall leaving {package} ({version_label}) unhooked: "
            f"unsupported version (supported {entry.version_range.spec})",
            token=runtime.config.zasp_token,
        )
        return (False, version_label)

    return (True, version_label)
