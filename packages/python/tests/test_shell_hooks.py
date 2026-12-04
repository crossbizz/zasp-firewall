"""Integration tests for subprocess and os shell execution hooks."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import zasp_firewall
from zasp_firewall.context import RequestContext, reset_request_context, set_request_context
from zasp_firewall.fail_open import set_fault_injector


def test_subprocess_blocks_shell_injection_and_argv_option_injection(tmp_path: Path) -> None:
    zasp_firewall.protect()
    marker = tmp_path / "pwned.txt"
    payload_input = f"ok && touch {marker}"
    ctx = RequestContext(
        request_id="req_sub_atk",
        method="GET",
        route="/ping",
        inputs=[("query", "host", payload_input), ("query", "opt", "--checkpoint=1")],
    )
    token = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_info:
            subprocess.run(f"echo {payload_input}", shell=True, check=False, capture_output=True)
        assert exc_info.value.rule_id == "shell_injection"
        assert exc_info.value.request_id == "req_sub_atk"

        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc_opt:
            subprocess.run(["tar", "-cf", "out.tar", "--checkpoint=1"], check=False)
        assert exc_opt.value.rule_id == "shell_injection"
    finally:
        reset_request_context(token)

    assert not marker.exists()


def test_subprocess_allows_benign_argv_metachars_and_safe_shell() -> None:
    zasp_firewall.protect()
    metachars = "hello; world && $(id)"
    ctx = RequestContext(
        request_id="req_sub_ok",
        method="GET",
        route="/echo",
        inputs=[("query", "msg", metachars), ("query", "host", "8.8.8.8")],
    )
    token = set_request_context(ctx)
    try:
        # Argv without shell MUST NOT block on shell metacharacters in positional data
        res = subprocess.run(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", metachars],
            check=True,
            capture_output=True,
            text=True,
        )
        assert res.stdout.strip() == metachars

        # Benign single word in shell=True also passes
        res_sh = subprocess.run(
            "echo 8.8.8.8",
            shell=True,
            check=True,
            capture_output=True,
            text=True,
        )
        assert res_sh.stdout.strip() == "8.8.8.8"
    finally:
        reset_request_context(token)


def test_subprocess_fails_open_on_injected_error() -> None:
    zasp_firewall.protect()
    ctx = RequestContext(
        request_id="req_sub_fault",
        method="GET",
        route="/echo",
        inputs=[("query", "msg", "ok; echo injected")],
    )
    token = set_request_context(ctx)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("subprocess boom")))
    try:
        res = subprocess.run(
            "echo ok; echo injected",
            shell=True,
            check=True,
            capture_output=True,
            text=True,
        )
        assert "injected" in res.stdout
    finally:
        set_fault_injector(None)
        reset_request_context(token)


def test_os_exec_blocks_os_system_and_popen_injection(tmp_path: Path) -> None:
    zasp_firewall.protect()
    marker = tmp_path / "os_pwned.txt"
    evil = f"foo && touch {marker}"
    ctx = RequestContext(
        request_id="req_os_atk",
        method="POST",
        route="/run",
        inputs=[("body", "arg", evil)],
    )
    token = set_request_context(ctx)
    try:
        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc1:
            os.system(f"echo {evil}")
        assert exc1.value.rule_id == "shell_injection"

        with pytest.raises(zasp_firewall.FirewallBlockedError) as exc2:
            os.popen(f"echo {evil}")
        assert exc2.value.rule_id == "shell_injection"
    finally:
        reset_request_context(token)
    assert not marker.exists()


def test_os_exec_allows_benign_popen_and_fails_open_on_error() -> None:
    zasp_firewall.protect()
    ctx = RequestContext(
        request_id="req_os_ok",
        method="GET",
        route="/version",
        inputs=[("query", "tag", "v1.2.3")],
    )
    token = set_request_context(ctx)
    try:
        with os.popen("echo v1.2.3") as stream:
            assert stream.read().strip() == "v1.2.3"
    finally:
        reset_request_context(token)

    ctx_fault = RequestContext(
        request_id="req_os_fault",
        method="GET",
        route="/run",
        inputs=[("query", "cmd", "ok; echo after")],
    )
    token = set_request_context(ctx_fault)
    set_fault_injector(lambda: (_ for _ in ()).throw(RuntimeError("os boom")))
    try:
        with os.popen("echo ok; echo after") as stream:
            assert "after" in stream.read()
    finally:
        set_fault_injector(None)
        reset_request_context(token)
