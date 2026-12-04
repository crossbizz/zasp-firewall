"""Anthropic SDK hook for Python (Messages API: sync, async, streaming, messages.stream)."""

from __future__ import annotations

import copy
import functools
import types
from collections import deque
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import FailOpenStreamScanner, create_stream_scanner
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.hooks.llm_payload import redact_anthropic_message, scan_anthropic_request
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_anthropic_hooked"
_INSTALLED = False


def _clone_event(ev: Any) -> Any:
    model_copy = getattr(ev, "model_copy", None)
    if callable(model_copy):
        try:
            return model_copy(deep=True)
        except Exception:
            pass
    try:
        return copy.deepcopy(ev)
    except Exception:
        return ev


def _make_text_delta_event(template: Any, text: str) -> Any:
    cloned = _clone_event(template)
    delta = getattr(cloned, "delta", None)
    if delta is not None and hasattr(delta, "text"):
        delta.text = text
    return cloned


class _GuardedAnthropicStream:
    """Sync wrapper over Anthropic `Stream[RawMessageStreamEvent]` using Rust `StreamScanner`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._iter = iter(inner)
        self._pending: deque[Any] = deque()
        self._last_delta_ev: Any = None
        self._flushed = False

    def __iter__(self) -> _GuardedAnthropicStream:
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
                        return _make_text_delta_event(self._last_delta_ev, tail)
                raise
            self._process_event(ev)

    def _process_event(self, ev: Any) -> None:
        ev_type = getattr(ev, "type", None)
        if ev_type == "content_block_delta":
            delta = getattr(ev, "delta", None)
            if getattr(delta, "type", None) == "text_delta":
                text = getattr(delta, "text", None)
                if isinstance(text, str) and text:
                    self._last_delta_ev = _clone_event(ev)
                    delta.text = self._scanner.push_chunk(text)
            self._pending.append(ev)
            return

        if ev_type in {"content_block_stop", "message_stop"} and not self._flushed:
            self._flushed = True
            tail = self._scanner.finish()
            if tail and self._last_delta_ev is not None:
                self._pending.append(_make_text_delta_event(self._last_delta_ev, tail))
            self._pending.append(ev)
            return

        self._pending.append(ev)

    def __enter__(self) -> _GuardedAnthropicStream:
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


class _GuardedAsyncAnthropicStream:
    """Async wrapper over Anthropic `AsyncStream[RawMessageStreamEvent]`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._aiter = inner.__aiter__()
        self._pending: deque[Any] = deque()
        self._last_delta_ev: Any = None
        self._flushed = False

    def __aiter__(self) -> _GuardedAsyncAnthropicStream:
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
                        return _make_text_delta_event(self._last_delta_ev, tail)
                raise
            self._process_event(ev)

    def _process_event(self, ev: Any) -> None:
        ev_type = getattr(ev, "type", None)
        if ev_type == "content_block_delta":
            delta = getattr(ev, "delta", None)
            if getattr(delta, "type", None) == "text_delta":
                text = getattr(delta, "text", None)
                if isinstance(text, str) and text:
                    self._last_delta_ev = _clone_event(ev)
                    delta.text = self._scanner.push_chunk(text)
            self._pending.append(ev)
            return

        if ev_type in {"content_block_stop", "message_stop"} and not self._flushed:
            self._flushed = True
            tail = self._scanner.finish()
            if tail and self._last_delta_ev is not None:
                self._pending.append(_make_text_delta_event(self._last_delta_ev, tail))
            self._pending.append(ev)
            return

        self._pending.append(ev)

    async def __aenter__(self) -> _GuardedAsyncAnthropicStream:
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


class _GuardedMessageStreamManager:
    """Context manager wrapper for `client.messages.stream(...)`."""

    def __init__(self, inner_manager: Any, model: str | None) -> None:
        self._inner = inner_manager
        self._model = model

    def __enter__(self) -> Any:
        msg_stream = self._inner.__enter__()
        raw = getattr(msg_stream, "_raw_stream", None)
        if raw is not None:
            scanner = create_stream_scanner(
                direction="output",
                sink_package="anthropic",
                sink_operation="messages.stream",
                provider="anthropic",
                model=self._model,
            )
            msg_stream._raw_stream = _GuardedAnthropicStream(raw, scanner)
        return msg_stream

    def __exit__(self, *args: Any) -> Any:
        return self._inner.__exit__(*args)


class _GuardedAsyncMessageStreamManager:
    """Async context manager wrapper for `async_client.messages.stream(...)`."""

    def __init__(self, inner_manager: Any, model: str | None) -> None:
        self._inner = inner_manager
        self._model = model

    async def __aenter__(self) -> Any:
        msg_stream = await self._inner.__aenter__()
        raw = getattr(msg_stream, "_raw_stream", None)
        if raw is not None:
            scanner = create_stream_scanner(
                direction="output",
                sink_package="anthropic",
                sink_operation="messages.stream",
                provider="anthropic",
                model=self._model,
            )
            msg_stream._raw_stream = _GuardedAsyncAnthropicStream(raw, scanner)
        return msg_stream

    async def __aexit__(self, *args: Any) -> Any:
        return await self._inner.__aexit__(*args)


def _prepare_anthropic_kwargs(
    kwargs: dict[str, Any],
    *,
    operation: str,
) -> tuple[dict[str, Any], str | None, bool]:
    model = str(kwargs["model"]) if isinstance(kwargs.get("model"), str) else None
    get_runtime().record_model_call("anthropic", model)
    is_stream = bool(kwargs.get("stream", False))
    new_kwargs = dict(kwargs)
    if "messages" in new_kwargs or "system" in new_kwargs:
        new_msgs, new_sys = scan_anthropic_request(
            new_kwargs.get("messages"),
            new_kwargs.get("system"),
            sink_package="anthropic",
            sink_operation=operation,
            model=model,
        )
        if "messages" in new_kwargs:
            new_kwargs["messages"] = new_msgs
        if "system" in new_kwargs:
            new_kwargs["system"] = new_sys
    return new_kwargs, model, is_stream


def _wrap_messages_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("anthropic", mod)
    if not supported:
        return

    msg_cls = getattr(mod, "Messages", None)
    if msg_cls is not None and not getattr(msg_cls, _HOOKED_ATTR, False):
        if hasattr(msg_cls, "create"):
            orig_create = msg_cls.create

            @functools.wraps(orig_create)
            def guarded_create(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model, is_stream = _prepare_anthropic_kwargs(
                        kwargs, operation="messages.create"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
                result = orig_create(self, *args, **safe_kwargs)
                if is_stream:
                    scanner = create_stream_scanner(
                        direction="output",
                        sink_package="anthropic",
                        sink_operation="messages.stream",
                        provider="anthropic",
                        model=model,
                    )
                    return _GuardedAnthropicStream(result, scanner)
                try:
                    return redact_anthropic_message(result, sink_package="anthropic", model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            msg_cls.create = guarded_create

        if hasattr(msg_cls, "stream"):
            orig_stream = msg_cls.stream

            @functools.wraps(orig_stream)
            def guarded_stream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model, _ = _prepare_anthropic_kwargs(
                        kwargs, operation="messages.stream"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                mgr = orig_stream(self, *args, **safe_kwargs)
                return _GuardedMessageStreamManager(mgr, model)

            msg_cls.stream = guarded_stream
        setattr(msg_cls, _HOOKED_ATTR, True)

    amsg_cls = getattr(mod, "AsyncMessages", None)
    if amsg_cls is not None and not getattr(amsg_cls, _HOOKED_ATTR, False):
        if hasattr(amsg_cls, "create"):
            orig_acreate = amsg_cls.create

            @functools.wraps(orig_acreate)
            async def guarded_acreate(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model, is_stream = _prepare_anthropic_kwargs(
                        kwargs, operation="messages.create"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
                result = await orig_acreate(self, *args, **safe_kwargs)
                if is_stream:
                    scanner = create_stream_scanner(
                        direction="output",
                        sink_package="anthropic",
                        sink_operation="messages.stream",
                        provider="anthropic",
                        model=model,
                    )
                    return _GuardedAsyncAnthropicStream(result, scanner)
                try:
                    return redact_anthropic_message(result, sink_package="anthropic", model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            amsg_cls.create = guarded_acreate

        if hasattr(amsg_cls, "stream"):
            orig_astream = amsg_cls.stream

            @functools.wraps(orig_astream)
            def guarded_astream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model, _ = _prepare_anthropic_kwargs(
                        kwargs, operation="messages.stream"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                mgr = orig_astream(self, *args, **safe_kwargs)
                return _GuardedAsyncMessageStreamManager(mgr, model)

            amsg_cls.stream = guarded_astream
        setattr(amsg_cls, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("anthropic", version=version)


def install_anthropic_hook() -> None:
    """Install post-import hooks for Anthropic Messages API (`create` and `stream`)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook("anthropic.resources.messages.messages", _wrap_messages_module)
    register_post_import_hook("anthropic.resources.messages", _wrap_messages_module)
