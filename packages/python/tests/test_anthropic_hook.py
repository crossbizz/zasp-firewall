"""Integration tests for Python Anthropic hook (sync, async, create, stream)."""

from __future__ import annotations

import asyncio

import anthropic
import pytest
from stub_llm_server import StubLlmServer

import zasp_firewall
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime

RAW_SSN = "123-45-6789"
RAW_API_KEY = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
RAW_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_anthropic_redacts_and_blocks_sync_async_and_streaming() -> None:
    zasp_firewall.protect()

    with StubLlmServer() as stub:
        client = anthropic.Anthropic(api_key="test-key", base_url=stub.base_url, max_retries=0)
        async_client = anthropic.AsyncAnthropic(
            api_key="test-key", base_url=stub.base_url, max_retries=0
        )

        # 1. Sync messages.create: outbound redacted before stub server, inbound redacted.
        stub.reset(response_text=f"Claude found token {RAW_API_KEY}.")
        msg = client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=128,
            system=f"Account SSN {RAW_SSN}",
            messages=[{"role": "user", "content": f"Process SSN {RAW_SSN}"}],
        )
        assert len(stub.requests) == 1
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert "[REDACTED:pii.us_ssn]" in stub.requests[0]["raw"]
        assert msg.content[0].text == "Claude found token [REDACTED:secret.generic_api_key]."

        # 2. Block-mode secret raises FirewallBlockedError with 0 requests sent!
        stub.reset()
        with pytest.raises(FirewallBlockedError) as exc_info:
            client.messages.create(
                model="claude-3-5-sonnet-20241022",
                max_tokens=128,
                messages=[{"role": "user", "content": f"Use {RAW_AWS_KEY}"}],
            )
        assert exc_info.value.rule_id == "secret.aws_access_key"
        assert len(stub.requests) == 0

        # 3. Sync messages.create(stream=True): secret split across SSE deltas is redacted!
        stub.reset(response_text=f"Delta SSN {RAW_SSN} end.")
        stub.stream_chunk_size = 3
        raw_stream = client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=128,
            messages=[{"role": "user", "content": f"Hi {RAW_SSN}"}],
            stream=True,
        )
        delta_parts: list[str] = []
        for ev in raw_stream:
            if getattr(ev, "type", None) == "content_block_delta":
                delta = getattr(ev, "delta", None)
                if getattr(delta, "type", None) == "text_delta":
                    delta_parts.append(getattr(delta, "text", ""))
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert "".join(delta_parts) == "Delta SSN [REDACTED:pii.us_ssn] end."

        # 4. Sync messages.stream(...) context manager: outbound redaction + block + text_stream.
        stub.reset(response_text=f"Manager stream {RAW_SSN} ok.")
        stub.stream_chunk_size = 4
        with client.messages.stream(
            model="claude-3-5-sonnet-20241022",
            max_tokens=128,
            messages=[{"role": "user", "content": f"Stream SSN {RAW_SSN}"}],
        ) as mstream:
            text_out = "".join(mstream.text_stream)
            final_text = mstream.get_final_text()
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert text_out == "Manager stream [REDACTED:pii.us_ssn] ok."
        assert final_text == "Manager stream [REDACTED:pii.us_ssn] ok."

        stub.reset()
        with pytest.raises(FirewallBlockedError) as stream_exc:
            with client.messages.stream(
                model="claude-3-5-sonnet-20241022",
                max_tokens=128,
                messages=[{"role": "user", "content": f"Key {RAW_AWS_KEY}"}],
            ):
                pass
        assert stream_exc.value.rule_id == "secret.aws_access_key"
        assert len(stub.requests) == 0

        # 5. Async messages.create + async messages.stream.
        async def _run_async() -> None:
            stub.reset(response_text=f"Async reply {RAW_SSN} ok.")
            amsg = await async_client.messages.create(
                model="claude-3-5-sonnet-20241022",
                max_tokens=128,
                messages=[{"role": "user", "content": f"Async SSN {RAW_SSN}"}],
            )
            assert RAW_SSN not in stub.requests[0]["raw"]
            assert amsg.content[0].text == "Async reply [REDACTED:pii.us_ssn] ok."

            stub.reset(response_text=f"Async stream {RAW_API_KEY} ok.")
            stub.stream_chunk_size = 5
            async with async_client.messages.stream(
                model="claude-3-5-sonnet-20241022",
                max_tokens=128,
                messages=[{"role": "user", "content": f"Async stream {RAW_SSN}"}],
            ) as astream:
                chunks = [t async for t in astream.text_stream]
                final_txt = await astream.get_final_text()
            assert RAW_SSN not in stub.requests[0]["raw"]
            assert "".join(chunks) == "Async stream [REDACTED:secret.generic_api_key] ok."
            assert final_txt == "Async stream [REDACTED:secret.generic_api_key] ok."

            await async_client.close()

        asyncio.run(_run_async())


def test_anthropic_allows_benign_calls_untouched() -> None:
    zasp_firewall.protect()
    with StubLlmServer() as stub:
        stub.reset(response_text="Release 2.4.1 ships on Friday.")
        client = anthropic.Anthropic(api_key="test-key", base_url=stub.base_url, max_retries=0)
        prompt = "Summarize release 2.4.1 notes."
        msg = client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=128,
            messages=[{"role": "user", "content": prompt}],
        )
        assert len(stub.requests) == 1
        assert stub.requests[0]["body"]["messages"][0]["content"] == prompt
        assert msg.content[0].text == "Release 2.4.1 ships on Friday."


def test_anthropic_hook_fails_open_on_injected_error() -> None:
    zasp_firewall.protect()

    def _boom() -> None:
        raise RuntimeError("injected guardrail core fault")

    set_fault_injector(_boom)
    try:
        with StubLlmServer() as stub:
            stub.reset(response_text="Anthropic fail-open succeeded.")
            client = anthropic.Anthropic(api_key="test-key", base_url=stub.base_url, max_retries=0)
            msg = client.messages.create(
                model="claude-3-5-sonnet-20241022",
                max_tokens=128,
                messages=[{"role": "user", "content": f"Fail open {RAW_AWS_KEY}"}],
            )
            assert len(stub.requests) == 1
            assert msg.content[0].text == "Anthropic fail-open succeeded."
    finally:
        set_fault_injector(None)
        get_runtime().reset_circuit_breaker("anthropic")
