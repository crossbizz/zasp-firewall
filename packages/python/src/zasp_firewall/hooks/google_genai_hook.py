"""Google GenAI (Gemini) SDK hook for Python (`google-genai`: sync, async, streaming)."""

from __future__ import annotations

import functools
import types
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import FailOpenStreamScanner, create_stream_scanner
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.google_genai_payload import (
    clone_gemini_obj,
    redact_gemini_response,
    scan_gemini_config,
    scan_gemini_contents,
)
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_google_genai_hooked"
_INSTALLED = False


def _make_tail_chunk(template: Any, text: str) -> Any:
    cloned = clone_gemini_obj(template)
    candidates = getattr(cloned, "candidates", None)
    if isinstance(candidates, list) and candidates:
        content = getattr(candidates[0], "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if isinstance(parts, list) and parts:
            parts[0].text = text
            for extra in parts[1:]:
                if isinstance(getattr(extra, "text", None), str):
                    extra.text = ""
    return cloned


def _scan_stream_chunk(chunk: Any, scanner: FailOpenStreamScanner) -> Any | None:
    last_template: Any = None
    candidates = getattr(chunk, "candidates", None)
    if not isinstance(candidates, list):
        return last_template
    for cand in candidates:
        content = getattr(cand, "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if not isinstance(parts, list):
            continue
        for part in parts:
            text = getattr(part, "text", None)
            if isinstance(text, str) and text:
                last_template = clone_gemini_obj(chunk)
                part.text = scanner.push_chunk(text)
    return last_template


class _GuardedGeminiStream:
    """Sync wrapper over Gemini `generate_content_stream` using Rust `StreamScanner`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._iter = iter(inner)
        self._scanner = scanner
        self._last_chunk: Any = None
        self._flushed = False

    def __iter__(self) -> _GuardedGeminiStream:
        return self

    def __next__(self) -> Any:
        try:
            chunk = next(self._iter)
        except StopIteration:
            if not self._flushed:
                self._flushed = True
                tail = self._scanner.finish()
                if tail and self._last_chunk is not None:
                    return _make_tail_chunk(self._last_chunk, tail)
            raise
        tmpl = _scan_stream_chunk(chunk, self._scanner)
        if tmpl is not None:
            self._last_chunk = tmpl
        return chunk

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _GuardedAsyncGeminiStream:
    """Async wrapper over Gemini `aio.models.generate_content_stream`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._aiter = inner.__aiter__()
        self._scanner = scanner
        self._last_chunk: Any = None
        self._flushed = False

    def __aiter__(self) -> _GuardedAsyncGeminiStream:
        return self

    async def __anext__(self) -> Any:
        try:
            chunk = await self._aiter.__anext__()
        except StopAsyncIteration:
            if not self._flushed:
                self._flushed = True
                tail = self._scanner.finish()
                if tail and self._last_chunk is not None:
                    return _make_tail_chunk(self._last_chunk, tail)
            raise
        tmpl = _scan_stream_chunk(chunk, self._scanner)
        if tmpl is not None:
            self._last_chunk = tmpl
        return chunk

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _prepare_kwargs(kwargs: dict[str, Any], *, operation: str) -> tuple[dict[str, Any], str | None]:
    model = str(kwargs["model"]) if isinstance(kwargs.get("model"), str) else None
    get_runtime().record_model_call("google", model)
    new_kwargs = dict(kwargs)
    if "contents" in new_kwargs and new_kwargs["contents"] is not None:
        new_kwargs["contents"] = scan_gemini_contents(
            new_kwargs["contents"],
            default_direction="input",
            sink_operation=operation,
            model=model,
        )
    if "config" in new_kwargs and new_kwargs["config"] is not None:
        new_kwargs["config"] = scan_gemini_config(
            new_kwargs["config"], sink_operation=operation, model=model
        )
    return new_kwargs, model


def _wrap_models_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("google-genai", mod)
    if not supported:
        return

    models_cls = getattr(mod, "Models", None)
    if models_cls is not None and not getattr(models_cls, _HOOKED_ATTR, False):
        if hasattr(models_cls, "generate_content"):
            orig_gen = models_cls.generate_content

            @functools.wraps(orig_gen)
            def guarded_gen(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(
                        kwargs, operation="models.generate_content"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = orig_gen(self, *args, **safe_kwargs)
                try:
                    return redact_gemini_response(result, model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            models_cls.generate_content = guarded_gen

        if hasattr(models_cls, "generate_content_stream"):
            orig_stream = models_cls.generate_content_stream

            @functools.wraps(orig_stream)
            def guarded_stream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(
                        kwargs, operation="models.generate_content_stream"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = orig_stream(self, *args, **safe_kwargs)
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="google-genai",
                    sink_operation="models.generate_content_stream",
                    provider="google",
                    model=model,
                )
                return _GuardedGeminiStream(result, scanner)

            models_cls.generate_content_stream = guarded_stream
        setattr(models_cls, _HOOKED_ATTR, True)

    amodels_cls = getattr(mod, "AsyncModels", None)
    if amodels_cls is not None and not getattr(amodels_cls, _HOOKED_ATTR, False):
        if hasattr(amodels_cls, "generate_content"):
            orig_agen = amodels_cls.generate_content

            @functools.wraps(orig_agen)
            async def guarded_agen(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(
                        kwargs, operation="models.generate_content"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = await orig_agen(self, *args, **safe_kwargs)
                try:
                    return redact_gemini_response(result, model=model)
                except FirewallBlockedError:
                    raise
                except Exception:
                    return result

            amodels_cls.generate_content = guarded_agen

        if hasattr(amodels_cls, "generate_content_stream"):
            orig_astream = amodels_cls.generate_content_stream

            @functools.wraps(orig_astream)
            async def guarded_astream(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    safe_kwargs, model = _prepare_kwargs(
                        kwargs, operation="models.generate_content_stream"
                    )
                except FirewallBlockedError:
                    raise
                except Exception:
                    safe_kwargs, model = kwargs, None
                result = await orig_astream(self, *args, **safe_kwargs)
                scanner = create_stream_scanner(
                    direction="output",
                    sink_package="google-genai",
                    sink_operation="models.generate_content_stream",
                    provider="google",
                    model=model,
                )
                return _GuardedAsyncGeminiStream(result, scanner)

            amodels_cls.generate_content_stream = guarded_astream
        setattr(amodels_cls, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("google-genai", version=version)


def install_google_genai_hook() -> None:
    """Install post-import hook for Google GenAI (`google.genai.models`)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook("google.genai.models", _wrap_models_module)
