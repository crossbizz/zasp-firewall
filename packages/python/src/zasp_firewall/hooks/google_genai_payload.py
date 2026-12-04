"""Structural payload walkers for Google GenAI (Gemini) requests & responses."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from zasp_firewall.guardrail_scan import scan_text

_TOOL_ROLES = frozenset({"function", "tool"})


def scan_gemini_str(text: str, *, direction: str, sink_operation: str, model: str | None) -> str:
    effective, _ = scan_text(
        direction=direction,
        text=text,
        sink_package="google-genai",
        sink_operation=sink_operation,
        provider="google",
        model=model,
    )
    return effective


def clone_gemini_obj(obj: Any) -> Any:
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


def _scan_nested_value(
    value: Any,
    *,
    direction: str,
    sink_operation: str,
    model: str | None,
) -> Any:
    if isinstance(value, str):
        return scan_gemini_str(
            value, direction=direction, sink_operation=sink_operation, model=model
        )
    if isinstance(value, Mapping):
        return {
            k: _scan_nested_value(
                v, direction=direction, sink_operation=sink_operation, model=model
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        out = [
            _scan_nested_value(
                item, direction=direction, sink_operation=sink_operation, model=model
            )
            for item in value
        ]
        return tuple(out) if isinstance(value, tuple) else out
    return value


def _scan_part(
    part: Any,
    *,
    default_direction: str,
    sink_operation: str,
    model: str | None,
) -> Any:
    if isinstance(part, str):
        return scan_gemini_str(
            part, direction=default_direction, sink_operation=sink_operation, model=model
        )
    if isinstance(part, Mapping):
        cloned = dict(part)
        if isinstance(cloned.get("text"), str):
            cloned["text"] = scan_gemini_str(
                cloned["text"],
                direction=default_direction,
                sink_operation=sink_operation,
                model=model,
            )
        for key in ("function_response", "functionResponse", "tool_response", "toolResponse"):
            if cloned.get(key) is not None:
                cloned[key] = _scan_nested_value(
                    cloned[key],
                    direction="tool_result",
                    sink_operation=sink_operation,
                    model=model,
                )
        return cloned

    cloned_obj = clone_gemini_obj(part)
    text_val = getattr(cloned_obj, "text", None)
    if isinstance(text_val, str):
        cloned_obj.text = scan_gemini_str(
            text_val, direction=default_direction, sink_operation=sink_operation, model=model
        )
    for attr in ("function_response", "tool_response"):
        fresp = getattr(cloned_obj, attr, None)
        if fresp is not None:
            resp_dict = getattr(fresp, "response", None)
            if resp_dict is not None:
                fresp.response = _scan_nested_value(
                    resp_dict,
                    direction="tool_result",
                    sink_operation=sink_operation,
                    model=model,
                )
            fparts = getattr(fresp, "parts", None)
            if isinstance(fparts, list):
                fresp.parts = [
                    _scan_part(
                        p,
                        default_direction="tool_result",
                        sink_operation=sink_operation,
                        model=model,
                    )
                    for p in fparts
                ]
    return cloned_obj


def scan_gemini_contents(
    contents: Any,
    *,
    default_direction: str,
    sink_operation: str,
    model: str | None,
) -> Any:
    if isinstance(contents, str):
        return scan_gemini_str(
            contents, direction=default_direction, sink_operation=sink_operation, model=model
        )
    if isinstance(contents, Mapping):
        cloned = dict(contents)
        role = str(cloned.get("role", "")).lower()
        direction = "tool_result" if role in _TOOL_ROLES else default_direction
        if isinstance(cloned.get("parts"), (list, tuple)):
            cloned["parts"] = [
                _scan_part(
                    p, default_direction=direction, sink_operation=sink_operation, model=model
                )
                for p in cloned["parts"]
            ]
        return _scan_part(
            cloned, default_direction=direction, sink_operation=sink_operation, model=model
        )
    if isinstance(contents, (list, tuple)):
        return [
            scan_gemini_contents(
                item,
                default_direction=default_direction,
                sink_operation=sink_operation,
                model=model,
            )
            for item in contents
        ]
    if hasattr(contents, "parts"):
        cloned_obj = clone_gemini_obj(contents)
        role = str(getattr(cloned_obj, "role", "") or "").lower()
        direction = "tool_result" if role in _TOOL_ROLES else default_direction
        parts = getattr(cloned_obj, "parts", None)
        if isinstance(parts, list):
            cloned_obj.parts = [
                _scan_part(
                    p, default_direction=direction, sink_operation=sink_operation, model=model
                )
                for p in parts
            ]
        return cloned_obj
    if hasattr(contents, "text") or hasattr(contents, "function_response"):
        return _scan_part(
            contents,
            default_direction=default_direction,
            sink_operation=sink_operation,
            model=model,
        )
    return contents


def scan_gemini_config(config: Any, *, sink_operation: str, model: str | None) -> Any:
    if config is None:
        return None
    if isinstance(config, Mapping):
        cloned = dict(config)
        for key in ("system_instruction", "systemInstruction"):
            if cloned.get(key) is not None:
                cloned[key] = scan_gemini_contents(
                    cloned[key],
                    default_direction="input",
                    sink_operation=sink_operation,
                    model=model,
                )
        return cloned
    sys_inst = getattr(config, "system_instruction", None)
    if sys_inst is not None:
        cloned_obj = clone_gemini_obj(config)
        cloned_obj.system_instruction = scan_gemini_contents(
            sys_inst,
            default_direction="input",
            sink_operation=sink_operation,
            model=model,
        )
        return cloned_obj
    return config


def redact_gemini_response(response: Any, *, model: str | None) -> Any:
    candidates = getattr(response, "candidates", None)
    if not isinstance(candidates, list):
        return response
    for cand in candidates:
        content = getattr(cand, "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if not isinstance(parts, list):
            continue
        for part in parts:
            text = getattr(part, "text", None)
            if isinstance(text, str) and text:
                part.text = scan_gemini_str(
                    text,
                    direction="output",
                    sink_operation="models.generate_content.response",
                    model=model,
                )
    return response
