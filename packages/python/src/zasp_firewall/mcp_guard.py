"""Fail-open MCP governance bridge delegating 100% of policy decisions to `zasp_core`."""

from __future__ import annotations

import contextvars
import json
import logging
import os
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any

from zasp_firewall.config import log_safe
from zasp_firewall.context import get_request_context
from zasp_firewall.fail_open import get_fault_injector
from zasp_firewall.runtime import get_runtime

_IN_MCP_GUARD: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_mcp_guard",
    default=False,
)

MAX_ARGUMENT_SCAN_BYTES = 64 * 1024


def extract_stdio_identity(command: Any) -> str:
    """Return ONLY the executable base name for a stdio MCP server (never args or env)."""
    if command is None:
        return "unknown-stdio"
    raw = os.fspath(command) if hasattr(command, "__fspath__") else str(command)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="ignore")
    cleaned = str(raw).strip().replace("\\", "/")
    if not cleaned:
        return "unknown-stdio"
    base = cleaned.rsplit("/", 1)[-1].strip()
    return base or "unknown-stdio"


def extract_http_identity(url: Any) -> str:
    """Return ONLY `host[:port]` for an HTTP/SSE MCP server (never credentials, path, or query)."""
    if url is None:
        return "unknown-http"
    raw = str(url).strip()
    if not raw:
        return "unknown-http"
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = parsed.hostname
        if not host:
            return "unknown-http"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parsed.port is not None:
            return f"{host}:{parsed.port}"
        return host
    except Exception:
        return "unknown-http"


def safe_serialize_arguments(arguments: Any) -> str | None:
    """Serialize tool arguments strictly for in-process core scanning (never logged or exported)."""
    if arguments is None:
        return None
    try:
        if isinstance(arguments, str):
            text = arguments
        else:
            text = json.dumps(arguments, default=str, ensure_ascii=False)
        if not text:
            return None
        if len(text.encode("utf-8", errors="ignore")) > MAX_ARGUMENT_SCAN_BYTES:
            return text[:MAX_ARGUMENT_SCAN_BYTES]
        return text
    except Exception:
        return None


def extract_schema_descriptions(input_schema: Any) -> list[str]:
    """Extract parameter description strings from a tool JSON Schema for core poisoning scan."""
    out: list[str] = []
    if not isinstance(input_schema, dict):
        return out

    def _walk(node: Any, depth: int) -> None:
        if depth > 6 or len(out) >= 64:
            return
        if isinstance(node, dict):
            desc = node.get("description")
            if isinstance(desc, str) and desc.strip():
                out.append(desc)
            props = node.get("properties")
            if isinstance(props, dict):
                for prop in props.values():
                    _walk(prop, depth + 1)
            for key in ("items", "additionalProperties"):
                sub = node.get(key)
                if isinstance(sub, dict):
                    _walk(sub, depth + 1)
            for key in ("anyOf", "oneOf", "allOf"):
                arr = node.get(key)
                if isinstance(arr, list):
                    for sub in arr:
                        _walk(sub, depth + 1)

    _walk(input_schema, 0)
    return out


def authorize_mcp_tool(
    *,
    server_identity: str,
    tool_name: str,
    sink_package: str = "mcp",
    sink_operation: str = "call_tool",
    role: str | None = None,
    tool_description: str | None = None,
    schema_descriptions: list[str] | None = None,
    arguments: Any = None,
    read_only_hint: bool | None = None,
    destructive_hint: bool | None = None,
    open_world_hint: bool | None = None,
) -> tuple[dict[str, Any], str]:
    """Ask `zasp-core` whether an MCP tool invocation is permitted.

    Returns `(verdict_dict, request_id)`. Never raises on internal errors (always fails open).
    """
    ctx = get_request_context()
    request_id = ctx.request_id if ctx is not None else "no-request"
    if _IN_MCP_GUARD.get():
        return {"action": "allow"}, request_id

    runtime = get_runtime()
    if runtime.is_kill_switched() or runtime.is_hook_disabled(sink_package):
        return {"action": "allow"}, request_id

    engine = runtime.engine
    if engine is None:
        return {"action": "allow"}, request_id

    effective_role = role if role is not None else (ctx.user_role if ctx is not None else None)
    deadline_ms = runtime.get_check_deadline_ms()
    started = time.perf_counter()
    guard_token = _IN_MCP_GUARD.set(True)
    try:
        try:
            injector = get_fault_injector()
            if injector is not None:
                injector()

            req_payload: dict[str, Any] = {
                "server_identity": server_identity or "unknown-mcp-server",
                "tool_name": tool_name or "",
                "sink_package": sink_package,
                "sink_operation": sink_operation,
                "service": runtime.config.service,
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            if effective_role is not None:
                req_payload["role"] = effective_role
            if tool_description is not None:
                req_payload["tool_description"] = tool_description
            if schema_descriptions:
                req_payload["schema_descriptions"] = schema_descriptions
            args_text = safe_serialize_arguments(arguments)
            if args_text is not None:
                req_payload["arguments_text"] = args_text
            if read_only_hint is not None:
                req_payload["read_only_hint"] = bool(read_only_hint)
            if destructive_hint is not None:
                req_payload["destructive_hint"] = bool(destructive_hint)
            if open_world_hint is not None:
                req_payload["open_world_hint"] = bool(open_world_hint)
            if ctx is not None:
                req_payload["request"] = json.loads(ctx.to_request_json())
                actor_json = ctx.to_actor_json()
                if actor_json:
                    req_payload["actor"] = json.loads(actor_json)

            raw_verdict = engine.authorize_mcp_tool_json(json.dumps(req_payload))
            verdict: dict[str, Any] = json.loads(raw_verdict)
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
            log_safe(
                logging.WARNING,
                f"zasp-firewall fail-open on {sink_package}.{sink_operation}: {type(exc).__name__}",
                token=runtime.config.zasp_token,
            )
            return {"action": "allow"}, request_id

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if deadline_ms > 0.0 and elapsed_ms > deadline_ms:
            runtime.checks_timed_out += 1
            runtime.record_hook_failure(sink_package, reason="deadline_exceeded")
            log_safe(
                logging.WARNING,
                f"zasp-firewall check deadline exceeded on {sink_package}.{sink_operation} "
                f"({elapsed_ms:.2f}ms > {deadline_ms:.2f}ms); failing open",
                token=runtime.config.zasp_token,
            )
            return {"action": "allow"}, request_id

        runtime.record_hook_success(sink_package)
        action = str(verdict.get("action", "allow"))
        if action in {"block", "redact", "monitor"}:
            rule_id = str(verdict.get("rule_id") or "mcp")
            log_safe(
                logging.WARNING,
                f"zasp-firewall {action.upper()} {rule_id} · mcp:{server_identity}:{tool_name} "
                f"· {request_id}",
                token=runtime.config.zasp_token,
            )
            runtime.notify_reporter()

        return verdict, request_id
    finally:
        _IN_MCP_GUARD.reset(guard_token)


def evaluate_mcp_tool_list(
    *,
    server_identity: str,
    tools: list[dict[str, Any]],
    sink_package: str = "mcp",
    sink_operation: str = "list_tools",
    role: str | None = None,
) -> dict[str, Any] | None:
    """Ask `zasp-core` to evaluate a `tools/list` response.

    Returns the parsed core outcome dict, or `None` on fail-open / kill switch / disabled hook.
    """
    if not tools or _IN_MCP_GUARD.get():
        return None

    runtime = get_runtime()
    if runtime.is_kill_switched() or runtime.is_hook_disabled(sink_package):
        return None

    engine = runtime.engine
    if engine is None:
        return None

    ctx = get_request_context()
    request_id = ctx.request_id if ctx is not None else "no-request"
    effective_role = role if role is not None else (ctx.user_role if ctx is not None else None)
    deadline_ms = runtime.get_check_deadline_ms()
    started = time.perf_counter()
    guard_token = _IN_MCP_GUARD.set(True)
    try:
        try:
            injector = get_fault_injector()
            if injector is not None:
                injector()

            req_payload: dict[str, Any] = {
                "server_identity": server_identity or "unknown-mcp-server",
                "tools": tools,
                "sink_package": sink_package,
                "sink_operation": sink_operation,
                "service": runtime.config.service,
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            if effective_role is not None:
                req_payload["role"] = effective_role
            if ctx is not None:
                req_payload["request"] = json.loads(ctx.to_request_json())
                actor_json = ctx.to_actor_json()
                if actor_json:
                    req_payload["actor"] = json.loads(actor_json)

            raw_outcome = engine.evaluate_mcp_tool_list_json(json.dumps(req_payload))
            outcome: dict[str, Any] = json.loads(raw_outcome)
        except Exception as exc:
            runtime.internal_errors += 1
            runtime.record_hook_failure(sink_package, reason=type(exc).__name__)
            log_safe(
                logging.WARNING,
                f"zasp-firewall fail-open on {sink_package}.{sink_operation}: {type(exc).__name__}",
                token=runtime.config.zasp_token,
            )
            return None

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if deadline_ms > 0.0 and elapsed_ms > deadline_ms:
            runtime.checks_timed_out += 1
            runtime.record_hook_failure(sink_package, reason="deadline_exceeded")
            return None

        runtime.record_hook_success(sink_package)
        removed = outcome.get("removed_names") or []
        if removed:
            log_safe(
                logging.WARNING,
                f"zasp-firewall FILTERED {len(removed)} tool(s) from mcp:{server_identity} "
                f"({sink_operation}) · {request_id}",
                token=runtime.config.zasp_token,
            )
            runtime.notify_reporter()
        return outcome
    finally:
        _IN_MCP_GUARD.reset(guard_token)
