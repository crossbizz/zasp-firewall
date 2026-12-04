"""Integration tests for Python OpenAI hook: sync, async, streaming, and Responses API."""

from __future__ import annotations

import asyncio

import openai
import pytest
from stub_llm_server import StubLlmServer

import zasp_firewall
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.fail_open import set_fault_injector
from zasp_firewall.runtime import get_runtime

RAW_SSN = "123-45-6789"
RAW_API_KEY = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
RAW_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_openai_redacts_and_blocks_sync_async_streaming_and_responses_api() -> None:
    zasp_firewall.protect()

    with StubLlmServer() as stub:
        client = openai.OpenAI(api_key="test-key", base_url=stub.openai_base_url, max_retries=0)
        async_client = openai.AsyncOpenAI(
            api_key="test-key", base_url=stub.openai_base_url, max_retries=0
        )

        # 1. Sync chat.completions.create: outbound SSN redacted before server, inbound redacted.
        stub.reset(response_text=f"Assistant echoes {RAW_API_KEY} back.")
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": f"My SSN is {RAW_SSN}, please help."}],
        )
        assert len(stub.requests) == 1
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert "[REDACTED:pii.us_ssn]" in stub.requests[0]["raw"]
        assert RAW_API_KEY not in (resp.choices[0].message.content or "")
        assert "[REDACTED:secret.generic_api_key]" in (resp.choices[0].message.content or "")

        # 2. Block-mode secret (AWS key) raises FirewallBlockedError BEFORE any HTTP call!
        stub.reset()
        with pytest.raises(FirewallBlockedError) as exc_info:
            client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": f"Deploy with {RAW_AWS_KEY}"}],
            )
        assert exc_info.value.rule_id == "secret.aws_access_key"
        assert len(stub.requests) == 0

        # 3. Sync streaming chat completions: secret split across 3-char SSE chunks is redacted!
        stub.reset(response_text=f"Streamed SSN {RAW_SSN} end.")
        stub.stream_chunk_size = 3
        stream = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": f"Verify {RAW_SSN}"}],
            stream=True,
        )
        collected = "".join(c.choices[0].delta.content or "" for c in stream if c.choices)
        assert len(stub.requests) == 1
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert "[REDACTED:pii.us_ssn]" in stub.requests[0]["raw"]
        assert collected == "Streamed SSN [REDACTED:pii.us_ssn] end."

        # 4. Sync Responses API (non-stream + streaming + block).
        stub.reset(response_text=f"Resp token {RAW_API_KEY} ok.")
        r = client.responses.create(
            model="gpt-4o-mini",
            input=f"Check SSN {RAW_SSN}",
        )
        assert len(stub.requests) == 1
        assert RAW_SSN not in stub.requests[0]["raw"]
        assert "[REDACTED:pii.us_ssn]" in stub.requests[0]["raw"]
        assert r.output_text == "Resp token [REDACTED:secret.generic_api_key] ok."

        stub.reset(response_text=f"Stream resp SSN {RAW_SSN} ok.")
        stub.stream_chunk_size = 4
        r_stream = client.responses.create(
            model="gpt-4o-mini",
            input=f"Check SSN {RAW_SSN}",
            stream=True,
        )
        deltas: list[str] = []
        done_texts: list[str] = []
        for ev in r_stream:
            if getattr(ev, "type", None) == "response.output_text.delta":
                deltas.append(getattr(ev, "delta", ""))
            elif getattr(ev, "type", None) == "response.output_text.done":
                done_texts.append(getattr(ev, "text", ""))
        assert "".join(deltas) == "Stream resp SSN [REDACTED:pii.us_ssn] ok."
        assert done_texts == ["Stream resp SSN [REDACTED:pii.us_ssn] ok."]

        stub.reset()
        with pytest.raises(FirewallBlockedError) as r_exc:
            client.responses.create(
                model="gpt-4o-mini",
                input=f"Leak {RAW_AWS_KEY}",
            )
        assert r_exc.value.rule_id == "secret.aws_access_key"
        assert len(stub.requests) == 0

        # 5. Async chat.completions + async streaming + async responses.create.
        async def _run_async() -> None:
            stub.reset(response_text=f"Async echo {RAW_SSN} done.")
            aresp = await async_client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": f"Async SSN {RAW_SSN}"}],
            )
            assert RAW_SSN not in stub.requests[0]["raw"]
            assert aresp.choices[0].message.content == "Async echo [REDACTED:pii.us_ssn] done."

            stub.reset(response_text=f"Async stream {RAW_API_KEY} done.")
            stub.stream_chunk_size = 5
            astream = await async_client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "Hello"}],
                stream=True,
            )
            parts = []
            async for chunk in astream:
                if chunk.choices and chunk.choices[0].delta.content:
                    parts.append(chunk.choices[0].delta.content)
            assert "".join(parts) == "Async stream [REDACTED:secret.generic_api_key] done."

            stub.reset(response_text="Async responses ok.")
            ar = await async_client.responses.create(
                model="gpt-4o-mini",
                input=f"Async resp SSN {RAW_SSN}",
            )
            assert RAW_SSN not in stub.requests[0]["raw"]
            assert "[REDACTED:pii.us_ssn]" in stub.requests[0]["raw"]
            assert ar.output_text == "Async responses ok."

            stub.reset(response_text=f"Async resp stream {RAW_SSN} ok.")
            stub.stream_chunk_size = 4
            ar_stream = await async_client.responses.create(
                model="gpt-4o-mini",
                input="Hello",
                stream=True,
            )
            rd = []
            async for ev in ar_stream:
                if getattr(ev, "type", None) == "response.output_text.delta":
                    rd.append(getattr(ev, "delta", ""))
            assert "".join(rd) == "Async resp stream [REDACTED:pii.us_ssn] ok."

            await async_client.close()

        asyncio.run(_run_async())


def test_openai_allows_benign_calls_untouched() -> None:
    zasp_firewall.protect()
    with StubLlmServer() as stub:
        stub.reset(response_text="Order 4111-1111-1111-1112 is scheduled for tomorrow.")
        client = openai.OpenAI(api_key="test-key", base_url=stub.openai_base_url, max_retries=0)
        prompt = "Summarize order 4111-1111-1111-1112 for Q4 planning."
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
        )
        assert len(stub.requests) == 1
        assert stub.requests[0]["body"]["messages"][0]["content"] == prompt
        assert resp.choices[0].message.content == (
            "Order 4111-1111-1111-1112 is scheduled for tomorrow."
        )


def test_openai_hook_fails_open_on_injected_error() -> None:
    zasp_firewall.protect()

    def _boom() -> None:
        raise RuntimeError("injected guardrail core fault")

    set_fault_injector(_boom)
    try:
        with StubLlmServer() as stub:
            stub.reset(response_text="Fail-open succeeded.")
            client = openai.OpenAI(api_key="test-key", base_url=stub.openai_base_url, max_retries=0)
            resp = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": f"Fail open test {RAW_AWS_KEY}"}],
            )
            assert len(stub.requests) == 1
            assert resp.choices[0].message.content == "Fail-open succeeded."
    finally:
        set_fault_injector(None)
        get_runtime().reset_circuit_breaker("openai")
