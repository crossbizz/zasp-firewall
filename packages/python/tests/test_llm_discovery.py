"""Integration tests for LLM provider/model discovery and inventory reporting to mock_zasp."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import anthropic
import openai
from stub_llm_server import StubLlmServer

import zasp_firewall
from zasp_firewall.runtime import get_runtime

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.mock_zasp.canary import DEFAULT_CANARIES  # noqa: E402
from tools.mock_zasp.server import MockZaspServer  # noqa: E402


def test_python_discovery_records_models_and_flushes_schema_valid_inventory(
    monkeypatch: object,
) -> None:
    zasp_firewall.protect()
    runtime = get_runtime()
    runtime.discovery.reset()
    runtime.stop_reporter()

    token = "zasp_live_discovery_test_token_123456"
    with MockZaspServer(valid_tokens={token}) as mock_zasp, StubLlmServer() as stub:
        prev_url = os.environ.get("ZASP_URL")
        prev_tok = os.environ.get("ZASP_TOKEN")
        prev_svc = os.environ.get("ZASP_SERVICE")
        try:
            os.environ["ZASP_URL"] = mock_zasp.url
            os.environ["ZASP_TOKEN"] = token
            os.environ["ZASP_SERVICE"] = "ai-checkout-py"
            runtime.reload_env_config()
            runtime.start_reporter()

            prompt_canary = DEFAULT_CANARIES["prompt"]
            api_canary = DEFAULT_CANARIES["api_key"]

            oa = openai.OpenAI(api_key="test-key", base_url=stub.openai_base_url, max_retries=0)
            oa.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": f"Hello {prompt_canary} {api_canary}"}],
            )
            oa.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "Second benign call"}],
            )
            oa.responses.create(
                model="gpt-4.1-mini",
                input="Benign responses call",
            )

            ant = anthropic.Anthropic(api_key="test-key", base_url=stub.base_url, max_retries=0)
            ant.messages.create(
                model="claude-3-5-sonnet-20241022",
                max_tokens=64,
                messages=[{"role": "user", "content": f"Note {prompt_canary}"}],
            )
            with ant.messages.stream(
                model="claude-3-5-haiku-20241022",
                max_tokens=64,
                messages=[{"role": "user", "content": "Stream hello"}],
            ) as s:
                _ = s.get_final_text()

            flushed = runtime.flush_inventory()
            assert flushed is True
            assert mock_zasp.state.schema_violations == []
            assert mock_zasp.state.canary_hits == []
            assert len(mock_zasp.state.inventories) >= 1

            inv = mock_zasp.state.inventories[-1]
            assert inv["schema"] == "zasp.firewall.inventory/v1"
            assert inv["service"] == "ai-checkout-py"
            assert inv["mcp_servers"] == []

            by_pair = {(m["provider"], m["model"]): m for m in inv["models"]}
            assert ("openai", "gpt-4o-mini") in by_pair
            assert by_pair[("openai", "gpt-4o-mini")]["call_count"] == 2
            assert ("openai", "gpt-4.1-mini") in by_pair
            assert by_pair[("openai", "gpt-4.1-mini")]["call_count"] == 1
            assert ("anthropic", "claude-3-5-sonnet-20241022") in by_pair
            assert ("anthropic", "claude-3-5-haiku-20241022") in by_pair

            raw_inv = json.dumps(inv)
            assert prompt_canary not in raw_inv
            assert api_canary not in raw_inv
            assert "test-key" not in raw_inv
        finally:
            runtime.stop_reporter()
            if prev_url is None:
                os.environ.pop("ZASP_URL", None)
            else:
                os.environ["ZASP_URL"] = prev_url
            if prev_tok is None:
                os.environ.pop("ZASP_TOKEN", None)
            else:
                os.environ["ZASP_TOKEN"] = prev_tok
            if prev_svc is None:
                os.environ.pop("ZASP_SERVICE", None)
            else:
                os.environ["ZASP_SERVICE"] = prev_svc
            runtime.reload_env_config()


def test_python_discovery_works_locally_with_zero_network_when_zasp_unconfigured() -> None:
    zasp_firewall.protect()
    runtime = get_runtime()
    runtime.discovery.reset()
    runtime.stop_reporter()

    prev_url = os.environ.pop("ZASP_URL", None)
    prev_tok = os.environ.pop("ZASP_TOKEN", None)
    try:
        runtime.reload_env_config()
        with StubLlmServer() as stub:
            oa = openai.OpenAI(api_key="test-key", base_url=stub.openai_base_url, max_retries=0)
            oa.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "Offline discovery test"}],
            )
        models = runtime.get_discovered_models()
        assert any(m["provider"] == "openai" and m["model"] == "gpt-4o-mini" for m in models)
        assert runtime.flush_inventory() is False
    finally:
        if prev_url is not None:
            os.environ["ZASP_URL"] = prev_url
        if prev_tok is not None:
            os.environ["ZASP_TOKEN"] = prev_tok
        runtime.reload_env_config()
