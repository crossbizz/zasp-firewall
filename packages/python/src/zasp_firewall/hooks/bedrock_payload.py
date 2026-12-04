"""Payload traversal & redaction helpers for AWS Bedrock (Converse + InvokeModel)."""

from __future__ import annotations

import io
import json
from typing import Any

from zasp_firewall.guardrail_scan import scan_text

_SINK_PKG = "botocore"


def _scan(
    text: str,
    *,
    direction: str,
    sink_operation: str,
    model: str | None,
) -> str:
    redacted, _ = scan_text(
        direction=direction,
        text=text,
        sink_package=_SINK_PKG,
        sink_operation=sink_operation,
        provider="bedrock",
        model=model,
    )
    return redacted


def _scan_converse_content_blocks(
    blocks: list[Any],
    *,
    direction: str,
    sink_operation: str,
    model: str | None,
) -> list[Any]:
    out: list[Any] = []
    for block in blocks:
        if not isinstance(block, dict):
            out.append(block)
            continue
        new_block = dict(block)
        if isinstance(new_block.get("text"), str):
            new_block["text"] = _scan(
                new_block["text"],
                direction=direction,
                sink_operation=sink_operation,
                model=model,
            )
        if isinstance(new_block.get("toolResult"), dict):
            tr = dict(new_block["toolResult"])
            if isinstance(tr.get("content"), list):
                tr["content"] = _scan_converse_content_blocks(
                    tr["content"],
                    direction="tool_result",
                    sink_operation=sink_operation,
                    model=model,
                )
            new_block["toolResult"] = tr
        if isinstance(new_block.get("json"), (dict, list)):
            raw_json = json.dumps(new_block["json"])
            scanned_json = _scan(
                raw_json,
                direction=direction,
                sink_operation=sink_operation,
                model=model,
            )
            if scanned_json != raw_json:
                try:
                    new_block["json"] = json.loads(scanned_json)
                except ValueError:
                    new_block["json"] = {"redacted": scanned_json}
        if isinstance(new_block.get("guardContent"), dict):
            gc = dict(new_block["guardContent"])
            if isinstance(gc.get("text"), dict) and isinstance(gc["text"].get("text"), str):
                gt = dict(gc["text"])
                gt["text"] = _scan(
                    gt["text"],
                    direction=direction,
                    sink_operation=sink_operation,
                    model=model,
                )
                gc["text"] = gt
            new_block["guardContent"] = gc
        out.append(new_block)
    return out


def scan_converse_params(
    params: dict[str, Any],
    *,
    sink_operation: str,
    model: str | None,
) -> dict[str, Any]:
    """Return a shallow-copied Converse / ConverseStream api_params with scanned/redacted text."""
    new_params = dict(params)
    if isinstance(new_params.get("system"), list):
        new_params["system"] = _scan_converse_content_blocks(
            new_params["system"],
            direction="input",
            sink_operation=sink_operation,
            model=model,
        )
    if isinstance(new_params.get("messages"), list):
        new_msgs: list[Any] = []
        for msg in new_params["messages"]:
            if not isinstance(msg, dict):
                new_msgs.append(msg)
                continue
            m = dict(msg)
            if isinstance(m.get("content"), list):
                m["content"] = _scan_converse_content_blocks(
                    m["content"],
                    direction="input",
                    sink_operation=sink_operation,
                    model=model,
                )
            new_msgs.append(m)
        new_params["messages"] = new_msgs
    return new_params


def redact_converse_response(response: Any, *, model: str | None) -> Any:
    """Scan and redact outbound text in a Bedrock Converse response dict."""
    if not isinstance(response, dict):
        return response
    output = response.get("output")
    if not isinstance(output, dict):
        return response
    message = output.get("message")
    if not isinstance(message, dict):
        return response
    content = message.get("content")
    if isinstance(content, list):
        message["content"] = _scan_converse_content_blocks(
            content,
            direction="output",
            sink_operation="converse.response",
            model=model,
        )
    return response


def _scan_model_messages(
    messages: list[Any],
    *,
    sink_operation: str,
    model: str | None,
) -> list[Any]:
    out: list[Any] = []
    for msg in messages:
        if not isinstance(msg, dict):
            out.append(msg)
            continue
        m = dict(msg)
        role = str(m.get("role", "")).lower()
        msg_dir = "tool_result" if role in {"tool", "function"} else "input"
        content = m.get("content")
        if isinstance(content, str):
            m["content"] = _scan(
                content, direction=msg_dir, sink_operation=sink_operation, model=model
            )
        elif isinstance(content, list):
            new_parts: list[Any] = []
            for part in content:
                if not isinstance(part, dict):
                    new_parts.append(part)
                    continue
                p = dict(part)
                p_type = str(p.get("type", "")).lower()
                part_dir = "tool_result" if p_type in {"tool_result", "document"} else msg_dir
                if isinstance(p.get("text"), str):
                    p["text"] = _scan(
                        p["text"], direction=part_dir, sink_operation=sink_operation, model=model
                    )
                if isinstance(p.get("content"), str):
                    p["content"] = _scan(
                        p["content"], direction=part_dir, sink_operation=sink_operation, model=model
                    )
                elif isinstance(p.get("content"), list):
                    p["content"] = _scan_converse_content_blocks(
                        p["content"],
                        direction=part_dir,
                        sink_operation=sink_operation,
                        model=model,
                    )
                new_parts.append(p)
            m["content"] = new_parts
        out.append(m)
    return out


def _decode_body(body: Any) -> tuple[str | None, bool]:
    """Decode InvokeModel body into (text, was_str)."""
    if isinstance(body, str):
        return body, True
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body).decode("utf-8", errors="replace"), False
    read_fn = getattr(body, "read", None)
    if callable(read_fn):
        raw = read_fn()
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace"), False
        if isinstance(raw, str):
            return raw, True
    return None, False


def scan_invoke_params(
    params: dict[str, Any],
    *,
    sink_operation: str,
    model: str | None,
) -> dict[str, Any]:
    """Scan InvokeModel / InvokeModelWithResponseStream JSON body (Claude/Titan/Nova/Llama)."""
    if "body" not in params:
        return params
    raw_text, was_str = _decode_body(params["body"])
    if raw_text is None:
        return params
    try:
        payload = json.loads(raw_text)
    except ValueError:
        return params
    if not isinstance(payload, dict):
        return params

    updated = dict(payload)
    # Anthropic Claude / Amazon Nova system & messages
    if isinstance(updated.get("system"), str):
        updated["system"] = _scan(
            updated["system"], direction="input", sink_operation=sink_operation, model=model
        )
    elif isinstance(updated.get("system"), list):
        updated["system"] = _scan_converse_content_blocks(
            updated["system"], direction="input", sink_operation=sink_operation, model=model
        )
    if isinstance(updated.get("messages"), list):
        updated["messages"] = _scan_model_messages(
            updated["messages"], sink_operation=sink_operation, model=model
        )
    # Amazon Titan
    if isinstance(updated.get("inputText"), str):
        updated["inputText"] = _scan(
            updated["inputText"], direction="input", sink_operation=sink_operation, model=model
        )
    # Meta Llama / generic prompt
    if isinstance(updated.get("prompt"), str):
        updated["prompt"] = _scan(
            updated["prompt"], direction="input", sink_operation=sink_operation, model=model
        )

    encoded_text = json.dumps(updated)
    new_params = dict(params)
    new_params["body"] = encoded_text if was_str else encoded_text.encode("utf-8")
    return new_params


def redact_invoke_response(response: Any, *, model: str | None) -> Any:
    """Scan and redact InvokeModel JSON response body (Claude/Titan/Nova/Llama)."""
    if not isinstance(response, dict) or "body" not in response:
        return response
    raw_body = response["body"]
    read_fn = getattr(raw_body, "read", None)
    if not callable(read_fn):
        return response
    raw_bytes = read_fn()
    if isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8")
    if not isinstance(raw_bytes, (bytes, bytearray)):
        return response

    def _restore(data: bytes) -> None:
        try:
            from botocore.response import StreamingBody

            response["body"] = StreamingBody(io.BytesIO(data), len(data))
        except Exception:
            response["body"] = io.BytesIO(data)

    try:
        payload = json.loads(bytes(raw_bytes).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        _restore(bytes(raw_bytes))
        return response

    if not isinstance(payload, dict):
        _restore(bytes(raw_bytes))
        return response

    # Anthropic Claude
    if isinstance(payload.get("content"), list):
        for block in payload["content"]:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                block["text"] = _scan(
                    block["text"],
                    direction="output",
                    sink_operation="invoke_model.response",
                    model=model,
                )
    # Amazon Titan
    if isinstance(payload.get("results"), list):
        for item in payload["results"]:
            if isinstance(item, dict) and isinstance(item.get("outputText"), str):
                item["outputText"] = _scan(
                    item["outputText"],
                    direction="output",
                    sink_operation="invoke_model.response",
                    model=model,
                )
    # Amazon Nova
    if isinstance(payload.get("output"), dict):
        msg = payload["output"].get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), list):
            msg["content"] = _scan_converse_content_blocks(
                msg["content"],
                direction="output",
                sink_operation="invoke_model.response",
                model=model,
            )
    # Meta Llama
    if isinstance(payload.get("generation"), str):
        payload["generation"] = _scan(
            payload["generation"],
            direction="output",
            sink_operation="invoke_model.response",
            model=model,
        )

    _restore(json.dumps(payload).encode("utf-8"))
    return response
