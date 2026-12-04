"""Structural walkers for OpenAI & Anthropic request/response payloads (zero detection logic)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from zasp_firewall.guardrail_scan import scan_text

_OPENAI_TOOL_ROLES = frozenset({"tool", "function"})


def _scan_str(
    text: str,
    *,
    direction: str,
    sink_package: str,
    sink_operation: str,
    provider: str,
    model: str | None,
) -> str:
    effective, _ = scan_text(
        direction=direction,
        text=text,
        sink_package=sink_package,
        sink_operation=sink_operation,
        provider=provider,
        model=model,
    )
    return effective


def _scan_content_parts(
    parts: Iterable[Any],
    *,
    default_direction: str,
    sink_package: str,
    sink_operation: str,
    provider: str,
    model: str | None,
) -> list[Any]:
    out: list[Any] = []
    for part in parts:
        if isinstance(part, str):
            out.append(
                _scan_str(
                    part,
                    direction=default_direction,
                    sink_package=sink_package,
                    sink_operation=sink_operation,
                    provider=provider,
                    model=model,
                )
            )
            continue
        if not isinstance(part, Mapping):
            out.append(part)
            continue

        cloned = dict(part)
        ptype = str(cloned.get("type", ""))
        if ptype == "tool_result":
            # Anthropic tool_result blocks carry untrusted external tool outputs.
            cloned["content"] = _scan_nested_content(
                cloned.get("content"),
                direction="tool_result",
                sink_package=sink_package,
                sink_operation=sink_operation,
                provider=provider,
                model=model,
            )
        elif ptype == "document":
            # Anthropic document blocks carry retrieved/external content.
            src = cloned.get("source")
            if isinstance(src, Mapping):
                src_copy = dict(src)
                if isinstance(src_copy.get("data"), str):
                    src_copy["data"] = _scan_str(
                        src_copy["data"],
                        direction="tool_result",
                        sink_package=sink_package,
                        sink_operation=sink_operation,
                        provider=provider,
                        model=model,
                    )
                if isinstance(src_copy.get("content"), (str, list, tuple)):
                    src_copy["content"] = _scan_nested_content(
                        src_copy["content"],
                        direction="tool_result",
                        sink_package=sink_package,
                        sink_operation=sink_operation,
                        provider=provider,
                        model=model,
                    )
                cloned["source"] = src_copy
        elif ptype == "search_result":
            if isinstance(cloned.get("content"), (str, list, tuple)):
                cloned["content"] = _scan_nested_content(
                    cloned["content"],
                    direction="tool_result",
                    sink_package=sink_package,
                    sink_operation=sink_operation,
                    provider=provider,
                    model=model,
                )
        elif isinstance(cloned.get("text"), str):
            cloned["text"] = _scan_str(
                cloned["text"],
                direction=default_direction,
                sink_package=sink_package,
                sink_operation=sink_operation,
                provider=provider,
                model=model,
            )
        elif isinstance(cloned.get("content"), (str, list, tuple)):
            cloned["content"] = _scan_nested_content(
                cloned.get("content"),
                direction=default_direction,
                sink_package=sink_package,
                sink_operation=sink_operation,
                provider=provider,
                model=model,
            )
        out.append(cloned)
    return out


def _scan_nested_content(
    value: Any,
    *,
    direction: str,
    sink_package: str,
    sink_operation: str,
    provider: str,
    model: str | None,
) -> Any:
    if isinstance(value, str):
        return _scan_str(
            value,
            direction=direction,
            sink_package=sink_package,
            sink_operation=sink_operation,
            provider=provider,
            model=model,
        )
    if isinstance(value, (list, tuple)):
        return _scan_content_parts(
            value,
            default_direction=direction,
            sink_package=sink_package,
            sink_operation=sink_operation,
            provider=provider,
            model=model,
        )
    return value


def scan_openai_messages(
    messages: Any,
    *,
    sink_package: str,
    sink_operation: str,
    model: str | None,
) -> Any:
    """Scan OpenAI Chat Completions `messages` and return sanitized copy."""
    if not isinstance(messages, Iterable) or isinstance(messages, (str, bytes, Mapping)):
        return messages

    sanitized: list[Any] = []
    for msg in messages:
        if not isinstance(msg, Mapping):
            sanitized.append(msg)
            continue
        cloned = dict(msg)
        role = str(cloned.get("role", "")).lower()
        direction = "tool_result" if role in _OPENAI_TOOL_ROLES else "input"
        if "content" in cloned and cloned["content"] is not None:
            cloned["content"] = _scan_nested_content(
                cloned["content"],
                direction=direction,
                sink_package=sink_package,
                sink_operation=sink_operation,
                provider="openai",
                model=model,
            )
        sanitized.append(cloned)
    return sanitized


def scan_openai_responses_input(
    input_val: Any,
    instructions: Any,
    *,
    sink_package: str,
    sink_operation: str,
    model: str | None,
) -> tuple[Any, Any]:
    """Scan OpenAI Responses API `input` and `instructions`."""
    new_instructions = instructions
    if isinstance(instructions, str):
        new_instructions = _scan_str(
            instructions,
            direction="input",
            sink_package=sink_package,
            sink_operation=sink_operation,
            provider="openai",
            model=model,
        )

    if isinstance(input_val, str):
        new_input: Any = _scan_str(
            input_val,
            direction="input",
            sink_package=sink_package,
            sink_operation=sink_operation,
            provider="openai",
            model=model,
        )
        return new_input, new_instructions

    if isinstance(input_val, Iterable) and not isinstance(input_val, (bytes, Mapping)):
        sanitized: list[Any] = []
        for item in input_val:
            if isinstance(item, str):
                sanitized.append(
                    _scan_str(
                        item,
                        direction="input",
                        sink_package=sink_package,
                        sink_operation=sink_operation,
                        provider="openai",
                        model=model,
                    )
                )
                continue
            if not isinstance(item, Mapping):
                sanitized.append(item)
                continue
            cloned = dict(item)
            itype = str(cloned.get("type", "")).lower()
            role = str(cloned.get("role", "")).lower()
            is_tool = itype in {"function_call_output", "tool_result", "mcp_call_output"} or (
                role in _OPENAI_TOOL_ROLES
            )
            direction = "tool_result" if is_tool else "input"
            if isinstance(cloned.get("output"), (str, list, tuple)):
                cloned["output"] = _scan_nested_content(
                    cloned["output"],
                    direction=direction,
                    sink_package=sink_package,
                    sink_operation=sink_operation,
                    provider="openai",
                    model=model,
                )
            if isinstance(cloned.get("content"), (str, list, tuple)):
                cloned["content"] = _scan_nested_content(
                    cloned["content"],
                    direction=direction,
                    sink_package=sink_package,
                    sink_operation=sink_operation,
                    provider="openai",
                    model=model,
                )
            if isinstance(cloned.get("text"), str):
                cloned["text"] = _scan_str(
                    cloned["text"],
                    direction=direction,
                    sink_package=sink_package,
                    sink_operation=sink_operation,
                    provider="openai",
                    model=model,
                )
            sanitized.append(cloned)
        return sanitized, new_instructions

    return input_val, new_instructions


def scan_anthropic_request(
    messages: Any,
    system: Any,
    *,
    sink_package: str,
    sink_operation: str,
    model: str | None,
) -> tuple[Any, Any]:
    """Scan Anthropic Messages API `messages` and `system` prompt."""
    new_system = system
    if isinstance(system, (str, list, tuple)):
        new_system = _scan_nested_content(
            system,
            direction="input",
            sink_package=sink_package,
            sink_operation=sink_operation,
            provider="anthropic",
            model=model,
        )

    if not isinstance(messages, Iterable) or isinstance(messages, (str, bytes, Mapping)):
        return messages, new_system

    sanitized: list[Any] = []
    for msg in messages:
        if not isinstance(msg, Mapping):
            sanitized.append(msg)
            continue
        cloned = dict(msg)
        if "content" in cloned and cloned["content"] is not None:
            cloned["content"] = _scan_nested_content(
                cloned["content"],
                direction="input",
                sink_package=sink_package,
                sink_operation=sink_operation,
                provider="anthropic",
                model=model,
            )
        sanitized.append(cloned)
    return sanitized, new_system


def redact_openai_chat_response(response: Any, *, sink_package: str, model: str | None) -> Any:
    """Scan non-streaming OpenAI ChatCompletion response fields in-place."""
    choices = getattr(response, "choices", None)
    if not isinstance(choices, list):
        return response
    for choice in choices:
        msg = getattr(choice, "message", None)
        if msg is None:
            continue
        content = getattr(msg, "content", None)
        if isinstance(content, str) and content:
            msg.content = _scan_str(
                content,
                direction="output",
                sink_package=sink_package,
                sink_operation="chat.completions.response",
                provider="openai",
                model=model,
            )
        refusal = getattr(msg, "refusal", None)
        if isinstance(refusal, str) and refusal:
            msg.refusal = _scan_str(
                refusal,
                direction="output",
                sink_package=sink_package,
                sink_operation="chat.completions.response",
                provider="openai",
                model=model,
            )
    return response


def redact_openai_responses_object(response: Any, *, sink_package: str, model: str | None) -> Any:
    """Scan non-streaming OpenAI Responses API `Response.output` text blocks."""
    output = getattr(response, "output", None)
    if not isinstance(output, list):
        return response
    for item in output:
        content = getattr(item, "content", None)
        if not isinstance(content, list):
            continue
        for block in content:
            text = getattr(block, "text", None)
            if isinstance(text, str) and text:
                block.text = _scan_str(
                    text,
                    direction="output",
                    sink_package=sink_package,
                    sink_operation="responses.response",
                    provider="openai",
                    model=model,
                )
    return response


def redact_anthropic_message(message: Any, *, sink_package: str, model: str | None) -> Any:
    """Scan non-streaming Anthropic `Message.content` text blocks."""
    content = getattr(message, "content", None)
    if not isinstance(content, list):
        return message
    for block in content:
        text = getattr(block, "text", None)
        if isinstance(text, str) and text:
            block.text = _scan_str(
                text,
                direction="output",
                sink_package=sink_package,
                sink_operation="messages.response",
                provider="anthropic",
                model=model,
            )
    return message
