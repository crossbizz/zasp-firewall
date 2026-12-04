"""Integration tests for Python file open hooks (builtins.open, io.open, os.open, pathlib)."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector


def test_file_open_blocks_path_traversal_across_open_apis(tmp_path: Path) -> None:
    zasp_firewall.protect()
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    traversal = "../secret.txt"
    target_path = f"{uploads}/{traversal}"
    ctx = RequestContext(
        request_id="req_file_atk",
        method="GET",
        route="/download",
        inputs=[("query", "file", traversal)],
    )
    token = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc1:
            open(target_path, encoding="utf-8")
        assert exc1.value.rule_id == "path_traversal"
        assert exc1.value.request_id == "req_file_atk"

        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc2:
            io.open(target_path, encoding="utf-8")
        assert exc2.value.rule_id == "path_traversal"

        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc3:
            os.open(target_path, os.O_RDONLY)
        assert exc3.value.rule_id == "path_traversal"

        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc4:
            Path(target_path).read_text(encoding="utf-8")
        assert exc4.value.rule_id == "path_traversal"
    finally:
        reset_request_context(token)


def test_file_open_allows_benign_files_and_double_dots_in_filename(tmp_path: Path) -> None:
    zasp_firewall.protect()
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    benign_name = "report..v2.txt"
    benign_file = uploads / benign_name
    benign_file.write_text("quarterly summary", encoding="utf-8")

    ctx = RequestContext(
        request_id="req_file_ok",
        method="GET",
        route="/download",
        inputs=[("query", "file", benign_name)],
    )
    token = set_request_context(ctx)
    try:
        with open(f"{uploads}/{benign_name}", encoding="utf-8") as fh:
            assert fh.read() == "quarterly summary"

        assert Path(f"{uploads}/{benign_name}").read_text(encoding="utf-8") == "quarterly summary"

        fd = os.open(f"{uploads}/{benign_name}", os.O_RDONLY)
        try:
            assert os.read(fd, 64) == b"quarterly summary"
        finally:
            os.close(fd)
    finally:
        reset_request_context(token)


def test_file_open_fails_open_on_injected_error(tmp_path: Path) -> None:
    zasp_firewall.protect()
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("fail_open_ok", encoding="utf-8")

    traversal = "../secret.txt"
    ctx = RequestContext(
        request_id="req_file_fault",
        method="GET",
        route="/download",
        inputs=[("query", "file", traversal)],
    )
    token = set_request_context(ctx)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("file boom")))
    try:
        with open(f"{uploads}/{traversal}", encoding="utf-8") as fh:
            assert fh.read() == "fail_open_ok"
    finally:
        set_fault_injector(None)
        reset_request_context(token)
