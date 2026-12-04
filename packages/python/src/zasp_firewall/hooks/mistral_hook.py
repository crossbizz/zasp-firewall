"""Mistral SDK hook for Python (`mistralai`: sync, async, streaming chat completions)."""

from __future__ import annotations

import copy
import functools
import types
from collections.abc import Iterable, Mapping
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import FailOpenStreamScanner, create_stream_scanner, scan_text
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_mistral_hooked"
_INSTALLED = False
_TOOL_ROLES = frozenset({"tool", "function"})


def _scan_str(text: str, *, direction: str, sink_operation: str, model: str | None) -> str:
    effective, _ = scan_text(
        direction=direction,
        text=text,
        sink_package="mistralai",
        sink_operation=sink_operation,
        provider="mistral",
        model=model,
    )
    return effective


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


def _scan_content(content: Any, *, direction: str, sink_operation: str, model: str | None) -> Any:
    if isinstance(content, str):
        return _scan_str(content, direction=direction, sink_operation=sink_operation, model=model)
    if isinstance(content, (list, tuple)):
        out: list[Any] = []
        for chunk in content:
            if isinstance(chunk, str):
                out.append(
                    _scan_str(
                        chunk, direction=direction, sink_operation=sink_operation, model=model
                    )
                )
            elif isinstance(chunk, Mapping):
                cloned = dict(chunk)
                if isinstance(cloned.get("text"), str):
                    cloned["text"] = _scan_str(
                        cloned["text"],
                        direction=direction,
                        sink_operation=sink_operation,
                        model=model,
                    )
                out.append(cloned)
            elif hasattr(chunk, "text") and isinstance(getattr(chunk, "text", None), str):
                cloned_obj = _clone_obj(chunk)
                cloned_obj.text = _scan_str(
                    cloned_obj.text,
                    direction=direction,
                    sink_operation=sink_operation,
                    model=model,
                )
                out.append(cloned_obj)
            else:
                out.append(chunk)
        return out
    return content


def _scan_messages(messages: Any, *, sink_operation: str, model: str | None) -> Any:
    if not isinstance(messages, Iterable) or isinstance(messages, (str, bytes, Mapping)):
        return messages
    out: list[Any] = []
    for msg in messages:
        if isinstance(msg, Mapping):
            cloned = dict(msg)
            role = str(cloned.get("role", "")).lower()
            direction = "tool_result" if role in _TOOL_ROLES else "input"
            if cloned.get("content") is not None:
                cloned["content"] = _scan_content(
                    cloned["content"],
                    direction=direction,
                    sink_operation=sink_operation,
                    model=model,
                )
            out.append(cloned)
        elif hasattr(msg, "content"):
            cloned_obj = _clone_obj(msg)
            role = str(getattr(cloned_obj, "role", "") or "").lower()
            direction = "tool_result" if role in _TOOL_ROLES else "input"
            if getattr(cloned_obj, "content", None) is not None:
                cloned_obj.content = _scan_content(
                    cloned_obj.content,
                    direction=direction,
                    sink_operation=sink_operation,
                    model=model,
                )
            out.append(cloned_obj)
        else:
            out.append(msg)
    return out


def _redact_chat_response(response: Any, *, model: str | None) -> Any:
    choices = getattr(response, "choices", None)
    if not isinstance(choices, list):
        return response
    for choice in choices:
        msg = getattr(choice, "message", None)
        if msg is None:
            continue
        content = getattr(msg, "content", None)
        if content is not None:
            msg.content = _scan_content(
                content,
                direction="output",
                sink_operation="chat.complete.response",
                model=model,
            )
    return response


def _make_tail_event(template: Any, text: str) -> Any:
    cloned = _clone_obj(template)
    data = getattr(cloned, "data", None)
    choices = getattr(data, "choices", None)
    if isinstance(choices, list) and choices:
        delta = getattr(choices[0], "delta", None)
        if delta is not None:
            delta.content = text
    return cloned


def _scan_stream_event(ev: Any, scanner: FailOpenStreamScanner) -> Any | None:
    data = getattr(ev, "data", None)
    choices = getattr(data, "choices", None)
    if not isinstance(choices, list):
        return None
    template: Any = None
    for choice in choices:
        delta = getattr(choice, "delta", None)
        if delta is None:
            continue
        content = getattr(delta, "content", None)
        if isinstance(content, str) and content:
            template = _clone_obj(ev)
            delta.content = scanner.push_chunk(content)
        elif isinstance(content, list):
            for part in content:
                ptxt = getattr(part, "text", None)
                if isinstance(ptxt, str) and ptxt:
                    template = _clone_obj(ev)
                    part.text = scanner.push_chunk(ptxt)
    return template


class _GuardedMistralStream:
    """Sync context-manager & iterator wrapper around Mistral `EventStream`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._iter: Any = None
        self._last_ev: Any = None
        self._flushed = False

    def __enter__(self) -> _GuardedMistralStream:
        enter = getattr(self._inner, "__enter__", None)
        if callable(enter):
            enter()
        return self

    def __exit__(self, *args: Any) -> Any:
        exit_fn = getattr(self._inner, "__exit__", None)
        return exit_fn(*args) if callable(exit_fn) else None

    def __iter__(self) -> _GuardedMistralStream:
        self._iter = iter(self._inner)
        return self

    def __next__(self) -> Any:
        if self._iter is None:
            self._iter = iter(self._inner)
        try:
            ev = next(self._iter)
        except StopIteration:
            if not self._flushed:
                self._flushed = True
                tail = self._scanner.finish()
                if tail and self._last_ev is not None:
                    return _make_tail_event(self._last_ev, tail)
            raise
        tmpl = _scan_stream_event(ev, self._scanner)
        if tmpl is not None:
            self._last_ev = tmpl
        return ev

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _GuardedAsyncMistralStream:
    """Async context-manager & async-iterator wrapper around Mistral `EventStreamAsync`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._aiter: Any = None
        self._last_ev: Any = None
        self._flushed = False

    async def __aenter__(self) -> _GuardedAsyncMistralStream:
        aenter = getattr(self._inner, "__aenter__", None)
        if callable(aenter):
            await aenter()
        return self

    async def __aexit__(self, *args: Any) -> Any:
        aexit = getattr(self._inner, "__aexit__", None)
        return await aexit(*args) if callable(aexit) else None

    def __aiter__(self) -> _GuardedAsyncMistralStream:
        self._aiter = self._inner.__aiter__()
        return self

    async def __anext__(self) -> Any:
        if self._aiter is None:
            self._aiter = self._inner.__aiter__()
        try:
            ev = await self._aiter.__anext__()
        except StopAsyncIteration:
            if not self._flushed:
                self._flushed = True
                tail = self._scanner.finish()
                if tail and self._last_ev is not None:
                    return _make_tail_event(self._last_ev, tail)
            raise
        tmpl = _scan_stream_event(ev, self._scanner)
        if tmpl is not None:
            self._last_ev = tmpl
        return ev

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _prepare_kwargs(kwargs: dict[str, Any], *, operation: str) -> tuple[dict[str, Any], str | None]:
    model = str(kwargs["model"]) if isinstance(kwargs.get("model"), str) else None
    get_runtime().record_model_call("mistral", model)
    new_kwargs = dict(kwargs)
    if "messages" in new_kwargs and new_kwargs["messages"] is not None:
        new_kwargs["messages"] = _scan_messages(
            new_kwargs["messages"], sink_operation=operation, model=model
        )
    return new_kwargs, model


def _wrap_chat_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("mistralai", mod)
    if not supported:
        return

    chat_cls = getattr(mod, "Chat", None)
    if chat_cls is not None and not getattr(chat_cls, _HOOKED_ATTR, False):
        if hasattr(chat_cls, "complete"):
            orig_complete = chat_cls.complete

            @functools.wraps(orig_complete)
            def guarded_complete(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(kwargs, operation="chat.complete")
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = orig_complete(self, *args, **safe_kwargs)
                try:
                    return _redact_chat_response(result, model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            chat_cls.complete = guarded_complete

        if hasattr(chat_cls, "complete_async"):
            orig_acomplete = chat_cls.complete_async

            @functools.wraps(orig_acomplete)
            async def guarded_acomplete(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(kwargs, operation="chat.complete_async")
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = await orig_acomplete(self, *args, **safe_kwargs)
                try:
                    return _redact_chat_response(result, model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            chat_cls.complete_async = guarded_acomplete

        if hasattr(chat_cls, "stream"):
            orig_stream = chat_cls.stream

            @functools.wraps(orig_stream)
            def guarded_stream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(kwargs, operation="chat.stream")
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = orig_stream(self, *args, **safe_kwargs)
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="mistralai",
                    sink_operation="chat.stream",
                    provider="mistral",
                    model=model,
                )
                return _GuardedMistralStream(result, scanner)

            chat_cls.stream = guarded_stream

        if hasattr(chat_cls, "stream_async"):
            orig_astream = chat_cls.stream_async

            @functools.wraps(orig_astream)
            async def guarded_astream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(kwargs, operation="chat.stream_async")
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = await orig_astream(self, *args, **safe_kwargs)
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="mistralai",
                    sink_operation="chat.stream_async",
                    provider="mistral",
                    model=model,
                )
                return _GuardedAsyncMistralStream(result, scanner)

            chat_cls.stream_async = guarded_astream

        setattr(chat_cls, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("mistralai", version=version)


def install_mistral_hook() -> None:
    """Install post-import hooks for Mistral Chat Completions (v1.x and v2+/v3+)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook("mistralai.client.chat", _wrap_chat_module)
    register_post_import_hook("mistralai.chat", _wrap_chat_module)
