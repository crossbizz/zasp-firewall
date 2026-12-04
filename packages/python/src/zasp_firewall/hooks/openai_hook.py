"""OpenAI SDK hook for Python (Chat Completions + Responses API; sync, async, streaming)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import create_stream_scanner
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.hooks.llm_payload import (
    redact_openai_chat_response,
    redact_openai_responses_object,
    scan_openai_messages,
    scan_openai_responses_input,
)
from zasp_firewall.hooks.openai_stream import (
    GuardedAsyncChatStream,
    GuardedAsyncResponsesStream,
    GuardedChatStream,
    GuardedResponsesStream,
)
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_openai_hooked"
_INSTALLED = False


def _prepare_chat_kwargs(kwargs: dict[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    model = str(kwargs["model"]) if isinstance(kwargs.get("model"), str) else None
    get_runtime().record_model_call("openai", model)
    is_stream = bool(kwargs.get("stream", False))
    new_kwargs = dict(kwargs)
    if "messages" in new_kwargs:
        new_kwargs["messages"] = scan_openai_messages(
            new_kwargs["messages"],
            sink_package="openai",
            sink_operation="chat.completions.create",
            model=model,
        )
    return new_kwargs, model, is_stream


def _prepare_responses_kwargs(kwargs: dict[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    model = str(kwargs["model"]) if isinstance(kwargs.get("model"), str) else None
    get_runtime().record_model_call("openai", model)
    is_stream = bool(kwargs.get("stream", False))
    new_kwargs = dict(kwargs)
    if "input" in new_kwargs or "instructions" in new_kwargs:
        new_input, new_instr = scan_openai_responses_input(
            new_kwargs.get("input"),
            new_kwargs.get("instructions"),
            sink_package="openai",
            sink_operation="responses.create",
            model=model,
        )
        if "input" in new_kwargs:
            new_kwargs["input"] = new_input
        if "instructions" in new_kwargs:
            new_kwargs["instructions"] = new_instr
    return new_kwargs, model, is_stream


def _wrap_chat_completions_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("openai", mod)
    if not supported:
        return

    completions_cls = getattr(mod, "Completions", None)
    if (
        completions_cls is not None
        and hasattr(completions_cls, "create")
        and not getattr(completions_cls, _HOOKED_ATTR, False)
    ):
        orig_create = completions_cls.create

        @functools.wraps(orig_create)
        def guarded_create(self: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                safe_kwargs, model, is_stream = _prepare_chat_kwargs(kwargs)
            except FirewallBlockedError:
                raise
            except Exception:
                safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
            result = orig_create(self, *args, **safe_kwargs)
            if is_stream:
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="openai",
                    sink_operation="chat.completions.stream",
                    provider="openai",
                    model=model,
                )
                return GuardedChatStream(result, scanner)
            try:
                return redact_openai_chat_response(result, sink_package="openai", model=model)
            except FirewallBlockedError:
                raise
            except Exception:
                return result

        completions_cls.create = guarded_create
        setattr(completions_cls, _HOOKED_ATTR, True)

    async_cls = getattr(mod, "AsyncCompletions", None)
    if (
        async_cls is not None
        and hasattr(async_cls, "create")
        and not getattr(async_cls, _HOOKED_ATTR, False)
    ):
        orig_acreate = async_cls.create

        @functools.wraps(orig_acreate)
        async def guarded_acreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                safe_kwargs, model, is_stream = _prepare_chat_kwargs(kwargs)
            except FirewallBlockedError:
                raise
            except Exception:
                safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
            result = await orig_acreate(self, *args, **safe_kwargs)
            if is_stream:
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="openai",
                    sink_operation="chat.completions.stream",
                    provider="openai",
                    model=model,
                )
                return GuardedAsyncChatStream(result, scanner)
            try:
                return redact_openai_chat_response(result, sink_package="openai", model=model)
            except FirewallBlockedError:
                raise
            except Exception:
                return result

        async_cls.create = guarded_acreate
        setattr(async_cls, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("openai", version=version)


def _wrap_responses_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("openai", mod)
    if not supported:
        return

    resp_cls = getattr(mod, "Responses", None)
    if (
        resp_cls is not None
        and hasattr(resp_cls, "create")
        and not getattr(resp_cls, _HOOKED_ATTR, False)
    ):
        orig_create = resp_cls.create

        @functools.wraps(orig_create)
        def guarded_rcreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                safe_kwargs, model, is_stream = _prepare_responses_kwargs(kwargs)
            except FirewallBlockedError:
                raise
            except Exception:
                safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
            result = orig_create(self, *args, **safe_kwargs)
            if is_stream:
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="openai",
                    sink_operation="responses.stream",
                    provider="openai",
                    model=model,
                )
                return GuardedResponsesStream(result, scanner, model)
            try:
                return redact_openai_responses_object(result, sink_package="openai", model=model)
            except FirewallBlockedError:
                raise
            except Exception:
                return result

        resp_cls.create = guarded_rcreate
        setattr(resp_cls, _HOOKED_ATTR, True)

    aresp_cls = getattr(mod, "AsyncResponses", None)
    if (
        aresp_cls is not None
        and hasattr(aresp_cls, "create")
        and not getattr(aresp_cls, _HOOKED_ATTR, False)
    ):
        orig_acreate = aresp_cls.create

        @functools.wraps(orig_acreate)
        async def guarded_racreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                safe_kwargs, model, is_stream = _prepare_responses_kwargs(kwargs)
            except FirewallBlockedError:
                raise
            except Exception:
                safe_kwargs, model, is_stream = kwargs, None, bool(kwargs.get("stream", False))
            result = await orig_acreate(self, *args, **safe_kwargs)
            if is_stream:
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="openai",
                    sink_operation="responses.stream",
                    provider="openai",
                    model=model,
                )
                return GuardedAsyncResponsesStream(result, scanner, model)
            try:
                return redact_openai_responses_object(result, sink_package="openai", model=model)
            except FirewallBlockedError:
                raise
            except Exception:
                return result

        aresp_cls.create = guarded_racreate
        setattr(aresp_cls, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("openai", version=version)


def install_openai_hook() -> None:
    """Install post-import hooks for OpenAI Chat Completions and Responses APIs."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook(
        "openai.resources.chat.completions.completions", _wrap_chat_completions_module
    )
    register_post_import_hook("openai.resources.chat.completions", _wrap_chat_completions_module)
    register_post_import_hook("openai.resources.responses.responses", _wrap_responses_module)
    register_post_import_hook("openai.resources.responses", _wrap_responses_module)
