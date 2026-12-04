"""Pure static and git checks enforced by Gate 0 (hygiene)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from evals.gates.common import run_cmd

CORE_FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("unwrap", re.compile(r"\.\s*unwrap\s*\(")),
    ("expect", re.compile(r"\.\s*expect\s*\(")),
    ("panic!", re.compile(r"\bpanic!\s*\(")),
    ("todo!", re.compile(r"\btodo!\s*\(")),
    ("unimplemented!", re.compile(r"\bunimplemented!\s*\(")),
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("std::fs", re.compile(r"\bstd::fs\b")),
    ("std::net", re.compile(r"\bstd::net\b")),
    ("std::thread", re.compile(r"\bstd::thread\b")),
    ("std::process", re.compile(r"\bstd::process\b")),
    ("std::io", re.compile(r"\bstd::io\b")),
]

RUST_SKIP_RE = re.compile(r"#\[\s*ignore\b")
PYTHON_SKIP_RE = re.compile(
    r"(@\s*pytest\.mark\.skip(?:if)?\b|\bpytest\.skip\s*\(|@\s*unittest\.skip(?:If|Unless)?\b|\bunittest\.skip\s*\()"
)
NODE_SKIP_RE = re.compile(r"(\b(?:test|it|describe)\.skip\s*\(|\{\s*skip\s*:\s*true\b)")

PACKAGE_DETECTOR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("forbidden-parser-import", re.compile(r"\b(?:sqlglot|sqlparse|libpg_query)\b")),
    (
        "detector-function-name",
        re.compile(r"\b(?:def|function)\s+detect_(?:sql|shell|path|ssrf|pii|secret|injection)\w*"),
    ),
    (
        "hardcoded-sqli-pattern",
        re.compile(r"['\"]\s*or\s+1\s*=\s*1\s*['\"]", re.IGNORECASE),
    ),
    ("luhn-in-package", re.compile(r"\b(?:def|function)\s+\w*luhn\w*", re.IGNORECASE)),
]


def _strip_c_style_comments_and_strings(text: str) -> str:
    """Replace // comments, /* */ comments, and double-quoted string interiors with spaces."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
        elif ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                elif text[i] == '"':
                    out.append('"')
                    i += 1
                    break
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def scan_rust_core_safety(core_src_dir: Path) -> list[str]:
    """Return file:line:rule findings for forbidden constructs in crates/zasp-core/src."""
    if not core_src_dir.exists():
        return []
    findings: list[str] = []
    for path in sorted(core_src_dir.rglob("*.rs")):
        raw = path.read_text(encoding="utf-8")
        cleaned = _strip_c_style_comments_and_strings(raw)
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            for label, pattern in CORE_FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{path.name}:{lineno}:{label}")
    return findings


def compare_thresholds(
    old: Any,
    new: Any,
    path: str = "",
) -> list[str]:
    """Compare thresholds.json against base branch; allow only enabled false->true."""
    problems: list[str] = []
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            here = f"{path}.{key}" if path else key
            if key not in new:
                problems.append(f"thresholds: removed {here}")
            elif key not in old:
                problems.append(f"thresholds: added {here}")
            else:
                problems.extend(compare_thresholds(old[key], new[key], here))
    elif old != new:
        switched_on = path.endswith("enabled") and old is False and new is True
        if not switched_on:
            problems.append(f"thresholds: {path} changed from {old!r} to {new!r}")
    return problems


def _resolve_base_ref(root: Path) -> str | None:
    for ref in ("origin/main", "main"):
        res = run_cmd(["git", "rev-parse", "--verify", "--quiet", ref], cwd=root)
        if res.returncode == 0:
            return ref
    return None


def check_thresholds_against_base(root: Path) -> list[str]:
    """Verify evals/thresholds.json has no disallowed changes relative to main."""
    current_path = root / "evals" / "thresholds.json"
    if not current_path.exists():
        return ["thresholds: evals/thresholds.json missing"]
    try:
        current = json.loads(current_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"thresholds: invalid json ({exc})"]

    base_ref = _resolve_base_ref(root)
    if base_ref is None:
        return []
    show = run_cmd(["git", "show", f"{base_ref}:evals/thresholds.json"], cwd=root)
    if show.returncode != 0:
        return []
    base = json.loads(show.stdout)
    return compare_thresholds(base, current)


def scan_skipped_tests(roots: list[Path]) -> list[str]:
    """Scan Rust, Python, and JS/TS files under given roots for skipped tests."""
    findings: list[str] = []
    skip_dirs = {"target", "node_modules", ".venv", "dist", "__pycache__", ".git"}
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            suffix = path.suffix
            if suffix not in {".rs", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.lstrip()
                if suffix == ".rs":
                    if not stripped.startswith("//") and RUST_SKIP_RE.search(line):
                        findings.append(f"{path.name}:{lineno}:rust-ignore")
                elif suffix == ".py":
                    if not stripped.startswith("#") and PYTHON_SKIP_RE.search(line):
                        findings.append(f"{path.name}:{lineno}:python-skip")
                else:
                    if not stripped.startswith("//") and NODE_SKIP_RE.search(line):
                        findings.append(f"{path.name}:{lineno}:node-skip")
    return findings


def scan_packages_for_detectors(packages_dir: Path) -> list[str]:
    """Ensure detection logic does not live inside language agent packages."""
    findings: list[str] = []
    src_dirs = [
        packages_dir / "python" / "src",
        packages_dir / "node" / "src",
    ]
    for src_dir in src_dirs:
        if not src_dir.exists():
            continue
        for path in sorted(src_dir.rglob("*")):
            if not path.is_file() or path.suffix not in {".py", ".ts", ".js", ".mjs"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for label, pattern in PACKAGE_DETECTOR_PATTERNS:
                    if pattern.search(line):
                        findings.append(f"{path.name}:{lineno}:{label}")
    return findings
