"""Streaming wrappers for Python OpenAI Chat Completions and Responses API."""

from __future__ import annotations

import copy
from collections import deque
from typing import Any

from zasp_firewall.guardrail_scan import FailOpenStreamScanner, scan_text
from zasp_firewall.hooks.llm_payload import redact_openai_responses_object


def _clone_obj(obj: Any) -> Any:
    model_copy = getattr(obj, "model_copy", None)
    if callable(model_copy):
        try:
            return model_copy(deep=True)
        except Exception:
            pass
    try:
        return copy.deepcopy(obj)
    except Exception:
        return obj


def _make_chat_flush_chunk(template: Any, text: str) -> Any:
    cloned = _clone_obj(template)
    choices = getattr(cloned, "choices", None)
    if isinstance(choices, list) and choices:
        choice = choices[0]
        delta = getattr(choice, "delta", None)
        if delta is not None and hasattr(delta, "content"):
            delta.content = text
        if hasattr(choice, "finish_reason"):
            choice.finish_reason = None
    return cloned


def _make_responses_flush_event(template: Any, text: str) -> Any:
    cloned = _clone_obj(template)
    if hasattr(cloned, "delta"):
        cloned.delta = text
    return cloned


def _process_chat_chunk(
    chunk: Any,
    scanner: FailOpenStreamScanner,
    pending: deque[Any],
    last_delta_chunk: Any,
    flushed: bool,
) -> tuple[Any, bool]:
    choices = getattr(chunk, "choices", None)
    if not isinstance(choices, list) or not choices:
        pending.append(chunk)
        return last_delta_chunk, flushed

    choice = choices[0]
    delta = getattr(choice, "delta", None)
    content = getattr(delta, "content", None) if delta is not None else None
    finish_reason = getattr(choice, "finish_reason", None)

    if isinstance(content, str) and content:
        last_delta_chunk = _clone_obj(chunk)
        safe = scanner.push_chunk(content)
        delta.content = safe
        if finish_reason is not None and not flushed:
            flushed = True
            delta.content = safe + scanner.finish()
        pending.append(chunk)
        return last_delta_chunk, flushed

    if finish_reason is not None and not flushed:
        flushed = True
        tail = scanner.finish()
        if tail and last_delta_chunk is not None:
            pending.append(_make_chat_flush_chunk(last_delta_chunk, tail))
    pending.append(chunk)
    return last_delta_chunk, flushed


def _process_responses_event(
    ev: Any,
    scanner: FailOpenStreamScanner,
    model: str | None,
    pending: deque[Any],
    last_delta_ev: Any,
    flushed: bool,
) -> tuple[Any, bool]:
    ev_type = getattr(ev, "type", None)
    if ev_type == "response.output_text.delta":
        delta = getattr(ev, "delta", None)
        if isinstance(delta, str) and delta:
            last_delta_ev = _clone_obj(ev)
            ev.delta = scanner.push_chunk(delta)
        pending.append(ev)
        return last_delta_ev, flushed

    if ev_type == "response.output_text.done":
        if not flushed:
            flushed = True
            tail = scanner.finish()
            if tail and last_delta_ev is not None:
                pending.append(_make_responses_flush_event(last_delta_ev, tail))
        text = getattr(ev, "text", None)
        if isinstance(text, str) and text:
            safe, _ = scan_text(
                direction="output",
                text=text,
                sink_package="openai",
                sink_operation="responses.stream_done",
                provider="openai",
                model=model,
            )
            ev.text = safe
        pending.append(ev)
        return last_delta_ev, flushed

    if ev_type == "response.completed":
        if not flushed:
            flushed = True
            tail = scanner.finish()
            if tail and last_delta_ev is not None:
                pending.append(_make_responses_flush_event(last_delta_ev, tail))
        resp = getattr(ev, "response", None)
        if resp is not None:
            redact_openai_responses_object(resp, sink_package="openai", model=model)
        pending.append(ev)
        return last_delta_ev, flushed

    pending.append(ev)
    return last_delta_ev, flushed


class GuardedChatStream:
    """Sync wrapper around OpenAI `Stream[ChatCompletionChunk]` using Rust `StreamScanner`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._iter = iter(inner)
        self._pending: deque[Any] = deque()
        self._last_delta_chunk: Any = None
        self._flushed = False

    def __iter__(self) -> GuardedChatStream:
        return self

    def __next__(self) -> Any:
        while True:
            if self._pending:
                return self._pending.popleft()
            try:
                chunk = next(self._iter)
            except StopIteration:
                if not self._flushed:
                    self._flushed = True
                    tail = self._scanner.finish()
                    if tail and self._last_delta_chunk is not None:
                        return _make_chat_flush_chunk(self._last_delta_chunk, tail)
                raise
            self._last_delta_chunk, self._flushed = _process_chat_chunk(
                chunk, self._scanner, self._pending, self._last_delta_chunk, self._flushed
            )

    def __enter__(self) -> GuardedChatStream:
        enter = getattr(self._inner, "__enter__", None)
        if callable(enter):
            enter()
        return self

    def __exit__(self, *args: Any) -> Any:
        exit_fn = getattr(self._inner, "__exit__", None)
        return exit_fn(*args) if callable(exit_fn) else None

    def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class GuardedAsyncChatStream:
    """Async wrapper around OpenAI `AsyncStream[ChatCompletionChunk]`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._aiter = inner.__aiter__()
        self._pending: deque[Any] = deque()
        self._last_delta_chunk: Any = None
        self._flushed = False

    def __aiter__(self) -> GuardedAsyncChatStream:
        return self

    async def __anext__(self) -> Any:
        while True:
            if self._pending:
                return self._pending.popleft()
            try:
                chunk = await self._aiter.__anext__()
            except StopAsyncIteration:
                if not self._flushed:
                    self._flushed = True
                    tail = self._scanner.finish()
                    if tail and self._last_delta_chunk is not None:
                        return _make_chat_flush_chunk(self._last_delta_chunk, tail)
                raise
            self._last_delta_chunk, self._flushed = _process_chat_chunk(
                chunk, self._scanner, self._pending, self._last_delta_chunk, self._flushed
            )

    async def __aenter__(self) -> GuardedAsyncChatStream:
        aenter = getattr(self._inner, "__aenter__", None)
        if callable(aenter):
            await aenter()
        return self

    async def __aexit__(self, *args: Any) -> Any:
        aexit = getattr(self._inner, "__aexit__", None)
        return await aexit(*args) if callable(aexit) else None

    async def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            await close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class GuardedResponsesStream:
    """Sync wrapper around OpenAI Responses API `Stream[ResponseStreamEvent]`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner, model: str | None) -> None:
        self._inner = inner
        self._scanner = scanner
        self._model = model
        self._iter = iter(inner)
        self._pending: deque[Any] = deque()
        self._last_delta_ev: Any = None
        self._flushed = False

    def __iter__(self) -> GuardedResponsesStream:
        return self

    def __next__(self) -> Any:
        while True:
            if self._pending:
                return self._pending.popleft()
            try:
                ev = next(self._iter)
            except StopIteration:
                if not self._flushed:
                    self._flushed = True
                    tail = self._scanner.finish()
                    if tail and self._last_delta_ev is not None:
                        return _make_responses_flush_event(self._last_delta_ev, tail)
                raise
            self._last_delta_ev, self._flushed = _process_responses_event(
                ev, self._scanner, self._model, self._pending, self._last_delta_ev, self._flushed
            )

    def __enter__(self) -> GuardedResponsesStream:
        enter = getattr(self._inner, "__enter__", None)
        if callable(enter):
            enter()
        return self

    def __exit__(self, *args: Any) -> Any:
        exit_fn = getattr(self._inner, "__exit__", None)
        return exit_fn(*args) if callable(exit_fn) else None

    def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class GuardedAsyncResponsesStream:
    """Async wrapper around OpenAI Responses API `AsyncStream[ResponseStreamEvent]`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner, model: str | None) -> None:
        self._inner = inner
        self._scanner = scanner
        self._model = model
        self._aiter = inner.__aiter__()
        self._pending: deque[Any] = deque()
        self._last_delta_ev: Any = None
        self._flushed = False

    def __aiter__(self) -> GuardedAsyncResponsesStream:
        return self

    async def __anext__(self) -> Any:
        while True:
            if self._pending:
                return self._pending.popleft()
            try:
                ev = await self._aiter.__anext__()
            except StopAsyncIteration:
                if not self._flushed:
                    self._flushed = True
                    tail = self._scanner.finish()
                    if tail and self._last_delta_ev is not None:
                        return _make_responses_flush_event(self._last_delta_ev, tail)
                raise
            self._last_delta_ev, self._flushed = _process_responses_event(
                ev, self._scanner, self._model, self._pending, self._last_delta_ev, self._flushed
            )

    async def __aenter__(self) -> GuardedAsyncResponsesStream:
        aenter = getattr(self._inner, "__aenter__", None)
        if callable(aenter):
            await aenter()
        return self

    async def __aexit__(self, *args: Any) -> Any:
        aexit = getattr(self._inner, "__aexit__", None)
        return await aexit(*args) if callable(aexit) else None

    async def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            await close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)
