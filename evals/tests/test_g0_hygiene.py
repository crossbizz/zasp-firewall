"""Unit tests for Gate 0 (hygiene) checks."""

from __future__ import annotations

from pathlib import Path

from evals.gates.g0_checks import (
    compare_thresholds,
    scan_packages_for_detectors,
    scan_rust_core_safety,
    scan_skipped_tests,
)


def test_core_safety_catches_unwrap_expect_panic_unsafe_and_io(tmp_path: Path) -> None:
    src = tmp_path / "lib.rs"
    src.write_text(
        "// Comments mentioning .unwrap() and unsafe are harmless\n"
        'const DOC: &str = "never call .expect()";\n'
        "pub fn bad(x: Option<i32>) -> i32 {\n"
        '    let _ = std::fs::read_to_string("a");\n'
        "    x.unwrap()\n"
        "}\n",
        encoding="utf-8",
    )
    findings = scan_rust_core_safety(tmp_path)
    assert any("unwrap" in f for f in findings)
    assert any("std::fs" in f for f in findings)
    assert not any(":1:" in f or ":2:" in f for f in findings)


def test_core_safety_passes_clean_rust(tmp_path: Path) -> None:
    src = tmp_path / "clean.rs"
    src.write_text(
        "/// Safe helper that never panics or uses unwrap.\n"
        "pub fn safe(x: Option<i32>) -> i32 {\n"
        "    x.unwrap_or(0)\n"
        "}\n",
        encoding="utf-8",
    )
    assert scan_rust_core_safety(tmp_path) == []


def test_compare_thresholds_allows_only_false_to_true_enabled() -> None:
    base = {
        "g0_hygiene": {"enabled": True},
        "g1_detection": {
            "attack_block_rate_min": 0.99,
            "rules": {"sql_injection": {"enabled": False}},
        },
    }
    allowed = {
        "g0_hygiene": {"enabled": True},
        "g1_detection": {
            "attack_block_rate_min": 0.99,
            "rules": {"sql_injection": {"enabled": True}},
        },
    }
    assert compare_thresholds(base, allowed) == []

    loosened = {
        "g0_hygiene": {"enabled": True},
        "g1_detection": {
            "attack_block_rate_min": 0.50,
            "rules": {"sql_injection": {"enabled": False}},
        },
    }
    issues = compare_thresholds(base, loosened)
    assert any("attack_block_rate_min" in i for i in issues)

    disabled = {
        "g0_hygiene": {"enabled": False},
        "g1_detection": {
            "attack_block_rate_min": 0.99,
            "rules": {"sql_injection": {"enabled": False}},
        },
    }
    issues_disabled = compare_thresholds(base, disabled)
    assert any("g0_hygiene.enabled" in i for i in issues_disabled)


def test_scan_skipped_tests_detects_rust_python_and_node_skips(tmp_path: Path) -> None:
    rs_file = tmp_path / "a.rs"
    py_file = tmp_path / "test_b.py"
    js_file = tmp_path / "c.test.mjs"

    rs_file.write_text("#[" + "ignore]\nfn skipped() {}\n", encoding="utf-8")
    py_file.write_text("@pytest.mark." + "skip(reason='x')\ndef test_x(): pass\n", encoding="utf-8")
    js_file.write_text("test." + "skip('disabled', () => {});\n", encoding="utf-8")

    findings = scan_skipped_tests([tmp_path])
    assert len(findings) == 3


def test_scan_packages_for_detectors_catches_detection_logic(tmp_path: Path) -> None:
    py_pkg = tmp_path / "python" / "src" / "zasp_firewall"
    py_pkg.mkdir(parents=True)
    bad = py_pkg / "bad_detector.py"
    bad.write_text(
        "import sqlglot\n"
        "def detect_sql_injection(query: str) -> bool:\n"
        "    return 'or 1=1' in query.lower()\n",
        encoding="utf-8",
    )
    findings = scan_packages_for_detectors(tmp_path)
    assert len(findings) >= 1
