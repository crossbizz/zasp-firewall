"""Unit tests for the PyO3 Rust StreamScanner binding across chunk boundaries."""

from __future__ import annotations

import json

from zasp_firewall import _core


def _stream_text(engine: _core.Engine, text: str, chunk_size: int) -> tuple[str, bool, str | None]:
    scanner = engine.new_stream_scanner("output")
    out_parts: list[str] = []
    blocked = False
    rule_id: str | None = None

    for i in range(0, len(text), chunk_size):
        res = json.loads(scanner.push_chunk(text[i : i + chunk_size]))
        out_parts.append(res.get("output", ""))
        if res.get("rule_id") and rule_id is None:
            rule_id = res["rule_id"]
        if res.get("action") == "block":
            blocked = True
            rule_id = res.get("rule_id")
            break

    if not blocked:
        fin = json.loads(scanner.finish())
        out_parts.append(fin.get("output", ""))
        if fin.get("rule_id") and rule_id is None:
            rule_id = fin["rule_id"]
        if fin.get("action") == "block":
            blocked = True
            rule_id = fin.get("rule_id")

    return "".join(out_parts), blocked, rule_id


def test_python_stream_scanner_redacts_split_secrets_identically_to_full_scan() -> None:
    engine = _core.Engine()
    payload = (
        "Response with SSN 123-45-6789, Visa 4111-1111-1111-1111, "
        "and token sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz "
        "plus safe order 4111-1111-1111-1112."
    )
    full_verdict = json.loads(engine.scan_text_json("output", payload))
    assert full_verdict["action"] == "redact"
    expected = full_verdict["redacted_text"]

    for width in (1, 2, 3, 7, 13):
        streamed, blocked, rule_id = _stream_text(engine, payload, width)
        assert not blocked
        assert rule_id is not None
        assert streamed == expected, f"mismatch at chunk width {width}"

    # Every single 2-way split boundary.
    for split_idx in range(1, len(payload)):
        scanner = engine.new_stream_scanner("output")
        r1 = json.loads(scanner.push_chunk(payload[:split_idx]))
        r2 = json.loads(scanner.push_chunk(payload[split_idx:]))
        r3 = json.loads(scanner.finish())
        assert r1["output"] + r2["output"] + r3["output"] == expected


def test_python_stream_scanner_blocks_split_aws_key() -> None:
    engine = _core.Engine()
    payload = "Export key AKIAIOSFODNN7EXAMPLE now."
    _, blocked, rule_id = _stream_text(engine, payload, 2)
    assert blocked is True
    assert rule_id == "secret.aws_access_key"
