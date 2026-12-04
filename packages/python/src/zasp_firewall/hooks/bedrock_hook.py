"""AWS Bedrock Runtime hook for Python (`boto3` / `botocore`): Converse, InvokeModel, streaming."""

from __future__ import annotations

import copy
import functools
import json
import types
from collections import deque
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import FailOpenStreamScanner, create_stream_scanner
from zasp_firewall.hooks.bedrock_payload import (
    redact_converse_response,
    redact_invoke_response,
    scan_converse_params,
    scan_invoke_params,
)
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_bedrock_hooked"
_INSTALLED = False

_BEDROCK_OPS = frozenset(
    {"Converse", "ConverseStream", "InvokeModel", "InvokeModelWithResponseStream"}
)


class _GuardedConverseStream:
    """Sync EventStream wrapper for `ConverseStream` backed by Rust `StreamScanner`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._iter = iter(inner)
        self._pending: deque[Any] = deque()
        self._last_delta: dict[str, Any] | None = None
        self._flushed = False

    def __iter__(self) -> _GuardedConverseStream:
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
                    if tail and self._last_delta is not None:
                        return self._make_delta(tail)
                raise
            self._process_event(ev)

    def _make_delta(self, text: str) -> dict[str, Any]:
        ev = copy.deepcopy(self._last_delta or {"contentBlockDelta": {"delta": {}}})
        ev.setdefault("contentBlockDelta", {}).setdefault("delta", {})["text"] = text
        return ev

    def _process_event(self, ev: Any) -> None:
        if isinstance(ev, dict) and "contentBlockDelta" in ev:
            delta_block = ev.get("contentBlockDelta")
            if isinstance(delta_block, dict):
                delta = delta_block.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("text"), str) and delta["text"]:
                    self._last_delta = copy.deepcopy(ev)
                    safe = self._scanner.push_chunk(delta["text"])
                    ev_copy = copy.deepcopy(ev)
                    ev_copy["contentBlockDelta"]["delta"]["text"] = safe
                    self._pending.append(ev_copy)
                    return

        if (
            isinstance(ev, dict)
            and ("contentBlockStop" in ev or "messageStop" in ev)
            and not self._flushed
        ):
            self._flushed = True
            tail = self._scanner.finish()
            if tail and self._last_delta is not None:
                self._pending.append(self._make_delta(tail))
            self._pending.append(ev)
            return

        self._pending.append(ev)

    def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _extract_invoke_chunk_text(parsed: dict[str, Any]) -> tuple[str | None, str]:
    delta = parsed.get("delta")
    if isinstance(delta, dict) and isinstance(delta.get("text"), str):
        return delta["text"], "claude"
    if isinstance(parsed.get("outputText"), str):
        return parsed["outputText"], "titan"
    if isinstance(parsed.get("generation"), str):
        return parsed["generation"], "llama"
    cbd = parsed.get("contentBlockDelta")
    if isinstance(cbd, dict):
        d = cbd.get("delta")
        if isinstance(d, dict) and isinstance(d.get("text"), str):
            return d["text"], "nova"
    return None, ""


def _set_invoke_chunk_text(parsed: dict[str, Any], kind: str, text: str) -> dict[str, Any]:
    updated = copy.deepcopy(parsed)
    if kind == "claude":
        updated.setdefault("delta", {})["text"] = text
    elif kind == "titan":
        updated["outputText"] = text
    elif kind == "llama":
        updated["generation"] = text
    elif kind == "nova":
        updated.setdefault("contentBlockDelta", {}).setdefault("delta", {})["text"] = text
    return updated


class _GuardedInvokeStream:
    """Sync EventStream wrapper for `InvokeModelWithResponseStream` backed by `StreamScanner`."""

    def __init__(self, inner: Any, scanner: FailOpenStreamScanner) -> None:
        self._inner = inner
        self._scanner = scanner
        self._iter = iter(inner)
        self._pending: deque[Any] = deque()
        self._last_template: tuple[dict[str, Any], str] | None = None
        self._flushed = False

    def __iter__(self) -> _GuardedInvokeStream:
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
                    if tail and self._last_template is not None:
                        tmpl, kind = self._last_template
                        return self._wrap_chunk(_set_invoke_chunk_text(tmpl, kind, tail))
                raise
            self._process_event(ev)

    @staticmethod
    def _wrap_chunk(payload: dict[str, Any]) -> dict[str, Any]:
        return {"chunk": {"bytes": json.dumps(payload).encode("utf-8")}}

    def _process_event(self, ev: Any) -> None:
        if not (isinstance(ev, dict) and isinstance(ev.get("chunk"), dict)):
            self._pending.append(ev)
            return
        raw_bytes = ev["chunk"].get("bytes")
        if not isinstance(raw_bytes, (bytes, bytearray)):
            self._pending.append(ev)
            return
        try:
            parsed = json.loads(bytes(raw_bytes).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._pending.append(ev)
            return
        if not isinstance(parsed, dict):
            self._pending.append(ev)
            return

        text, kind = _extract_invoke_chunk_text(parsed)
        if text is not None and text:
            self._last_template = (copy.deepcopy(parsed), kind)
            safe = self._scanner.push_chunk(text)
            self._pending.append(self._wrap_chunk(_set_invoke_chunk_text(parsed, kind, safe)))
            return

        if (
            parsed.get("type") in {"content_block_stop", "message_stop"}
            or "contentBlockStop" in parsed
            or "messageStop" in parsed
        ) and not self._flushed:
            self._flushed = True
            tail = self._scanner.finish()
            if tail and self._last_template is not None:
                tmpl, kind = self._last_template
                self._pending.append(self._wrap_chunk(_set_invoke_chunk_text(tmpl, kind, tail)))
            self._pending.append(ev)
            return

        self._pending.append(ev)

    def close(self) -> None:
        close_fn = getattr(self._inner, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _wrap_botocore_client(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("botocore", mod)
    if not supported:
        return

    base_cls = getattr(mod, "BaseClient", None)
    if base_cls is None or getattr(base_cls, _HOOKED_ATTR, False):
        return
    orig_make_api_call = getattr(base_cls, "_make_api_call", None)
    if not callable(orig_make_api_call):
        return

    @functools.wraps(orig_make_api_call)
    def guarded_make_api_call(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        service_name = getattr(getattr(self, "_service_model", None), "service_name", None)
        if service_name != "bedrock-runtime" or operation_name not in _BEDROCK_OPS:
            return orig_make_api_call(self, operation_name, api_params)

        model = str(api_params["modelId"]) if isinstance(api_params.get("modelId"), str) else None
        get_runtime().record_model_call("bedrock", model)

        safe_params = api_params
        try:
            if operation_name in {"Converse", "ConverseStream"}:
                safe_params = scan_converse_params(
                    api_params, sink_operation=operation_name.lower(), model=model
                )
            else:
                safe_params = scan_invoke_params(
                    api_params, sink_operation=operation_name.lower(), model=model
                )
        except FirewallBlockedError:
            raise
        except Exception:
            safe_params = api_params

        response = orig_make_api_call(self, operation_name, safe_params)

        try:
            if operation_name == "Converse":
                return redact_converse_response(response, model=model)
            if operation_name == "ConverseStream" and isinstance(response, dict):
                if "stream" in response:
                    scanner = create_stream_scanner(
                        direction="output",
                        sink_package="botocore",
                        sink_operation="converse_stream",
                        provider="bedrock",
                        model=model,
                    )
                    response["stream"] = _GuardedConverseStream(response["stream"], scanner)
                return response
            if operation_name == "InvokeModel":
                return redact_invoke_response(response, model=model)
            if operation_name == "InvokeModelWithResponseStream" and isinstance(response, dict):
                if "body" in response:
                    scanner = create_stream_scanner(
                        direction="output",
                        sink_package="botocore",
                        sink_operation="invoke_model_with_response_stream",
                        provider="bedrock",
                        model=model,
                    )
                    response["body"] = _GuardedInvokeStream(response["body"], scanner)
                return response
        except FirewallBlockedError:
            raise
        except Exception:
            return response
        return response

    base_cls._make_api_call = guarded_make_api_call
    setattr(base_cls, _HOOKED_ATTR, True)
    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("botocore", version=version)


def install_bedrock_hook() -> None:
    """Install post-import hook for AWS Bedrock Runtime (`boto3`/`botocore`)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook("botocore.client", _wrap_botocore_client)
