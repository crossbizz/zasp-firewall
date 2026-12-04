"""Diagnostic checks for `zasp-firewall doctor`."""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zasp_firewall import _core
from zasp_firewall.exporters.http_exporter import FirewallHttpExporter
from zasp_firewall.hooks.compatibility import HOOK_COMPATIBILITY_TABLE, detect_module_version
from zasp_firewall.policy_watcher import DEFAULT_POLICY_FILENAME
from zasp_firewall.ux import format_zasp_destination

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
AGENT_VERSION = "0.1.0"


@dataclass
class DoctorReport:
    """Structured diagnostic result returned by `run_doctor`."""

    ok: bool
    lines: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)
    hooked: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    policy_valid: bool = True
    zasp_checked: bool = False
    zasp_ok: bool = True

    @property
    def primary_fix(self) -> str | None:
        return self.fixes[0] if self.fixes else None

    def format_output(self) -> str:
        out = list(self.lines)
        if self.ok or not self.fixes:
            out.append("All good")
        else:
            out.append(f"Fix: {self.fixes[0]}")
        return "\n".join(out) + "\n"


def _parse_version_overrides(env: dict[str, str]) -> dict[str, str]:
    raw = env.get("ZASP_DOCTOR_VERSION_OVERRIDES", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {
                str(k): str(v)
                for k, v in parsed.items()
                if isinstance(k, str) and isinstance(v, str)
            }
    except Exception:
        pass
    return {}


def _build_doctor_test_batch(instance_id: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "schema": "zasp.firewall.events/v1",
        "instance_id": instance_id,
        "events": [
            {
                "event_id": str(uuid.uuid4()),
                "at": now,
                "rule_id": "doctor.test",
                "category": "injection",
                "severity": "info",
                "action": "monitor",
                "sink": {
                    "kind": "ingress",
                    "package": "zasp-firewall",
                    "operation": "doctor.test",
                },
                "payload": {
                    "bytes": 0,
                    "sha256": EMPTY_SHA256,
                },
                "request": {
                    "id": f"req_doctor_{uuid.uuid4().hex[:12]}",
                    "method": "DOCTOR",
                    "route": "/_zasp/doctor",
                },
            }
        ],
    }


def _inspect_packages(
    version_overrides: dict[str, str],
) -> tuple[list[str], list[tuple[str, str, str]]]:
    hooked: list[str] = []
    unsupported: list[tuple[str, str, str]] = []
    for pkg, entry in HOOK_COMPATIBILITY_TABLE.items():
        detected = version_overrides.get(pkg) or detect_module_version(pkg)
        if detected is None:
            continue
        if entry.version_range.contains(detected):
            hooked.append(f"{pkg}@{detected}")
        else:
            unsupported.append((pkg, detected, entry.version_range.spec))
    return hooked, unsupported


def _inspect_policy(
    *,
    cwd: Path,
    env: dict[str, str],
    policy_path: str | None,
) -> tuple[str, str | None, bool]:
    explicit = policy_path or env.get("ZASP_FIREWALL_POLICY_FILE", "").strip()
    if explicit:
        target = Path(explicit)
        if not target.is_absolute():
            target = cwd / target
        if not target.is_file():
            return (
                f"policy: missing ({target})",
                f"Create the policy file at {target} or unset ZASP_FIREWALL_POLICY_FILE.",
                False,
            )
    else:
        default_candidate = cwd / DEFAULT_POLICY_FILENAME
        if not default_candidate.is_file():
            mode = (env.get("ZASP_FIREWALL_MODE") or "block").strip().lower() or "block"
            return (f"policy: built-in defaults (mode={mode})", None, True)
        target = default_candidate

    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        return (
            f"policy: unreadable ({target}: {exc.strerror or exc})",
            f"Check read permissions on {target}.",
            False,
        )

    try:
        cfg_json = _core.validate_policy_toml(raw)
        cfg = json.loads(cfg_json)
        mode = cfg.get("mode", "block")
        return (f"policy: {target.name} valid (mode={mode})", None, True)
    except Exception as exc:
        err_text = str(exc).strip() or "invalid policy file"
        return (
            f"policy: invalid ({target.name}: {err_text})",
            f"Fix syntax or schema error in {target}: {err_text}",
            False,
        )


def _inspect_zasp(
    *,
    env: dict[str, str],
    timeout_s: float,
) -> tuple[str, str | None, bool, bool]:
    zasp_url = env.get("ZASP_URL", "").strip() or None
    zasp_token = env.get("ZASP_TOKEN", "").strip() or None

    if not zasp_url and not zasp_token:
        return (
            "zasp: not configured (standalone mode — 0 outbound connections)",
            None,
            False,
            True,
        )
    if zasp_token and not zasp_url:
        return (
            "zasp: misconfigured (ZASP_TOKEN set without ZASP_URL)",
            "Set ZASP_URL alongside ZASP_TOKEN (or unset ZASP_TOKEN for standalone mode).",
            True,
            False,
        )
    if zasp_url and not zasp_token:
        return (
            "zasp: misconfigured (ZASP_URL set without ZASP_TOKEN)",
            "Set ZASP_TOKEN alongside ZASP_URL (or unset ZASP_URL for standalone mode).",
            True,
            False,
        )

    assert zasp_url is not None and zasp_token is not None
    dest = format_zasp_destination(zasp_url, zasp_token)
    exporter = FirewallHttpExporter(
        base_url=zasp_url,
        token=zasp_token,
        timeout_s=timeout_s,
    )
    try:
        res = exporter.export_events(_build_doctor_test_batch(str(uuid.uuid4())))
    finally:
        exporter.close()

    if res.status == "ok":
        code = res.http_status or 200
        return (
            f"zasp: {dest} · connected, auth ok, test event accepted (HTTP {code})",
            None,
            True,
            True,
        )
    if res.http_status in (401, 403):
        return (
            f"zasp: {dest} · authentication failed (HTTP {res.http_status})",
            f"Check ZASP_TOKEN — Zasp server at {dest} rejected authentication "
            f"(HTTP {res.http_status}).",
            True,
            False,
        )
    if res.http_status is not None:
        return (
            f"zasp: {dest} · test event rejected (HTTP {res.http_status})",
            f"Check Zasp endpoint at {dest} (returned HTTP {res.http_status}).",
            True,
            False,
        )
    reason = res.error or "connection error"
    return (
        f"zasp: {dest} · unreachable ({reason})",
        f"Verify ZASP_URL ({dest}) is reachable from this host ({reason}).",
        True,
        False,
    )


def run_doctor(
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    policy_path: str | None = None,
    timeout_s: float = 5.0,
) -> DoctorReport:
    """Run all local and optional Zasp diagnostics and return a `DoctorReport`."""
    effective_env = dict(os.environ if env is None else env)
    effective_cwd = Path.cwd() if cwd is None else Path(cwd)
    lines: list[str] = []
    fixes: list[str] = []

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    try:
        core_ver = _core.core_version()
        lines.append(
            f"zasp-firewall doctor · python {py_ver} · agent {AGENT_VERSION} · core {core_ver}"
        )
    except Exception:
        lines.append(
            f"zasp-firewall doctor · python {py_ver} · agent {AGENT_VERSION} · core unavailable"
        )
        fixes.append("Reinstall zasp-firewall so the native Rust core binding loads cleanly.")

    overrides = _parse_version_overrides(effective_env)
    hooked, unsupported = _inspect_packages(overrides)
    lines.append(f"hooked: {', '.join(hooked) if hooked else 'none'}")
    if unsupported:
        unsup_labels = [f"{pkg}@{ver} (supported {spec})" for pkg, ver, spec in unsupported]
        lines.append(f"unsupported: {', '.join(unsup_labels)}")
        pkg0, ver0, spec0 = unsupported[0]
        fixes.append(f"Upgrade or pin {pkg0} ({ver0}) to a supported version ({spec0}).")
    else:
        lines.append("unsupported: none")

    policy_line, policy_fix, policy_valid = _inspect_policy(
        cwd=effective_cwd,
        env=effective_env,
        policy_path=policy_path,
    )
    lines.append(policy_line)
    if policy_fix:
        fixes.append(policy_fix)

    zasp_line, zasp_fix, zasp_checked, zasp_ok = _inspect_zasp(
        env=effective_env,
        timeout_s=timeout_s,
    )
    lines.append(zasp_line)
    if zasp_fix:
        fixes.append(zasp_fix)

    return DoctorReport(
        ok=len(fixes) == 0,
        lines=lines,
        fixes=fixes,
        hooked=hooked,
        unsupported=[f"{pkg}@{ver}" for pkg, ver, _ in unsupported],
        policy_valid=policy_valid,
        zasp_checked=zasp_checked,
        zasp_ok=zasp_ok,
    )
