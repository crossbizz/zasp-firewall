"""MCP client hooks for Python `mcp` SDK (stdio, Streamable HTTP, and SSE transports)."""

from __future__ import annotations

import functools
import threading
import types
import weakref
from contextlib import asynccontextmanager
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.mcp_guard import (
    authorize_mcp_tool,
    evaluate_mcp_tool_list,
    extract_http_identity,
    extract_schema_descriptions,
    extract_stdio_identity,
)
from zasp_firewall.runtime import get_runtime

_HOOK_INSTALLED = False
_PATCHED_ATTR = "_zasp_mcp_client_hooked"
_IDENTITY_ATTR = "_zasp_mcp_server_identity"
_TRANSPORT_ATTR = "_zasp_mcp_transport"

_STREAM_LOCK = threading.Lock()
_STREAM_WEAK_MAP: weakref.WeakKeyDictionary[Any, tuple[str, str]] = weakref.WeakKeyDictionary()
_STREAM_ID_FALLBACK: dict[int, tuple[str, str]] = {}
_MAX_FALLBACK_ENTRIES = 1024


def _register_streams(streams: Any, identity: str, transport: str) -> list[int]:
    """Associate transport `(identity, transport)` with yielded read/write streams."""
    fallback_ids: list[int] = []
    targets: list[Any] = []
    if isinstance(streams, (tuple, list)):
        targets.extend(streams[:2])
    else:
        for attr in ("read_stream", "write_stream"):
            val = getattr(streams, attr, None)
            if val is not None:
                targets.append(val)
    with _STREAM_LOCK:
        for obj in targets:
            if obj is None:
                continue
            try:
                _STREAM_WEAK_MAP[obj] = (identity, transport)
            except TypeError:
                if len(_STREAM_ID_FALLBACK) >= _MAX_FALLBACK_ENTRIES:
                    _STREAM_ID_FALLBACK.clear()
                obj_id = id(obj)
                _STREAM_ID_FALLBACK[obj_id] = (identity, transport)
                fallback_ids.append(obj_id)
    return fallback_ids


def _unregister_stream_ids(fallback_ids: list[int]) -> None:
    if not fallback_ids:
        return
    with _STREAM_LOCK:
        for obj_id in fallback_ids:
            _STREAM_ID_FALLBACK.pop(obj_id, None)


def _lookup_stream_identity(*streams: Any) -> tuple[str, str] | None:
    with _STREAM_LOCK:
        for obj in streams:
            if obj is None:
                continue
            try:
                hit = _STREAM_WEAK_MAP.get(obj)
                if hit is not None:
                    return hit
            except TypeError:
                pass
            hit = _STREAM_ID_FALLBACK.get(id(obj))
            if hit is not None:
                return hit
    return None


def _build_blocked_call_tool_result(request_id: str) -> Any:
    """Build a normal MCP `CallToolResult` with `isError=True` so the model can continue."""
    import mcp.types as mcp_types

    message = f"MCP tool call blocked by firewall policy ({request_id})"
    text_block = mcp_types.TextContent(type="text", text=message)
    fields = getattr(mcp_types.CallToolResult, "model_fields", {})
    if "is_error" in fields:
        return mcp_types.CallToolResult(content=[text_block], is_error=True)
    return mcp_types.CallToolResult(content=[text_block], isError=True)


def _session_identity(session: Any) -> tuple[str, str]:
    identity = getattr(session, _IDENTITY_ATTR, None)
    transport = getattr(session, _TRANSPORT_ATTR, None)
    if isinstance(identity, str) and identity:
        return identity, str(transport or "stdio")

    init_res = getattr(session, "_initialize_result", None)
    if init_res is not None:
        info = getattr(init_res, "server_info", None) or getattr(init_res, "serverInfo", None)
        name = getattr(info, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip(), str(transport or "stdio")

    return "unknown-mcp-server", str(transport or "stdio")


def _wrap_stdio_module(mod: types.ModuleType) -> None:
    orig_fn = getattr(mod, "stdio_client", None)
    if orig_fn is None or getattr(orig_fn, _PATCHED_ATTR, False):
        return

    @asynccontextmanager
    @functools.wraps(orig_fn)
    async def zasp_stdio_client(server: Any, *args: Any, **kwargs: Any) -> Any:
        identity = extract_stdio_identity(getattr(server, "command", None))
        try:
            get_runtime().record_mcp_server(identity, transport="stdio")
        except Exception:
            pass
        fallback_ids: list[int] = []
        async with orig_fn(server, *args, **kwargs) as streams:
            try:
                fallback_ids = _register_streams(streams, identity, "stdio")
            except Exception:
                pass
            try:
                yield streams
            finally:
                _unregister_stream_ids(fallback_ids)

    setattr(zasp_stdio_client, _PATCHED_ATTR, True)
    setattr(mod, "stdio_client", zasp_stdio_client)


def _wrap_http_context_fn(
    mod: types.ModuleType,
    attr_name: str,
    transport_kind: str,
) -> None:
    orig_fn = getattr(mod, attr_name, None)
    if orig_fn is None or getattr(orig_fn, _PATCHED_ATTR, False):
        return

    @asynccontextmanager
    @functools.wraps(orig_fn)
    async def zasp_http_client(url: Any, *args: Any, **kwargs: Any) -> Any:
        identity = extract_http_identity(url)
        try:
            get_runtime().record_mcp_server(identity, transport=transport_kind)
        except Exception:
            pass
        fallback_ids: list[int] = []
        async with orig_fn(url, *args, **kwargs) as streams:
            try:
                fallback_ids = _register_streams(streams, identity, transport_kind)
            except Exception:
                pass
            try:
                yield streams
            finally:
                _unregister_stream_ids(fallback_ids)

    setattr(zasp_http_client, _PATCHED_ATTR, True)
    setattr(mod, attr_name, zasp_http_client)


def _tool_to_wire_item(tool: Any) -> dict[str, Any]:
    """Convert an MCP `Tool` model or dict into a core `McpToolListItem` payload."""
    is_dict = isinstance(tool, dict)
    name = tool.get("name") if is_dict else getattr(tool, "name", "")
    desc = tool.get("description") if is_dict else getattr(tool, "description", None)
    input_schema = (
        tool.get("inputSchema") or tool.get("input_schema")
        if is_dict
        else getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None)
    )
    annotations = tool.get("annotations") if is_dict else getattr(tool, "annotations", None)

    item: dict[str, Any] = {"name": str(name or "")}
    if isinstance(desc, str) and desc:
        item["description"] = desc
    schema_descs = extract_schema_descriptions(input_schema)
    if schema_descs:
        item["schema_descriptions"] = schema_descs
    if annotations is not None:
        ann_is_dict = isinstance(annotations, dict)
        for wire_key, snake_key, camel_key in (
            ("read_only_hint", "read_only_hint", "readOnlyHint"),
            ("destructive_hint", "destructive_hint", "destructiveHint"),
            ("open_world_hint", "open_world_hint", "openWorldHint"),
        ):
            val = (
                annotations.get(snake_key)
                if ann_is_dict and snake_key in annotations
                else annotations.get(camel_key)
                if ann_is_dict
                else getattr(annotations, snake_key, None)
                if getattr(annotations, snake_key, None) is not None
                else getattr(annotations, camel_key, None)
            )
            if isinstance(val, bool):
                item[wire_key] = val
    return item


def _filter_list_tools_result(session: Any, result: Any) -> Any:
    """Filter a `ListToolsResult` using `zasp-core`; returns original on fail-open."""
    raw_tools = result.get("tools") if isinstance(result, dict) else getattr(result, "tools", None)
    if not isinstance(raw_tools, list) or not raw_tools:
        return result

    server_id, transport = _session_identity(session)
    wire_items = [_tool_to_wire_item(tool) for tool in raw_tools]
    try:
        observed_names = [item["name"] for item in wire_items if item.get("name")]
        get_runtime().record_mcp_server(server_id, transport=transport, tools=observed_names)
    except Exception:
        pass
    outcome = evaluate_mcp_tool_list(
        server_identity=server_id,
        tools=wire_items,
        sink_package="mcp",
        sink_operation="client.list_tools",
    )
    if outcome is None:
        return result

    decisions = outcome.get("decisions")
    if not isinstance(decisions, list) or len(decisions) != len(raw_tools):
        allowed_set = set(outcome.get("allowed_names") or [])
        filtered = [t for t, w in zip(raw_tools, wire_items) if w["name"] in allowed_set]
    else:
        filtered = [t for t, dec in zip(raw_tools, decisions) if bool(dec.get("allowed", True))]

    if isinstance(result, dict):
        return {**result, "tools": filtered}
    model_copy = getattr(result, "model_copy", None)
    if callable(model_copy):
        return model_copy(update={"tools": filtered})
    setattr(result, "tools", filtered)
    return result


def _wrap_client_session_class(session_cls: type[Any]) -> None:
    if getattr(session_cls, _PATCHED_ATTR, False):
        return

    orig_init = session_cls.__init__

    @functools.wraps(orig_init)
    def zasp_session_init(self: Any, *args: Any, **kwargs: Any) -> None:
        orig_init(self, *args, **kwargs)
        try:
            read_s = args[0] if len(args) > 0 else kwargs.get("read_stream")
            write_s = args[1] if len(args) > 1 else kwargs.get("write_stream")
            found = _lookup_stream_identity(read_s, write_s)
            if found is not None:
                setattr(self, _IDENTITY_ATTR, found[0])
                setattr(self, _TRANSPORT_ATTR, found[1])
        except Exception:
            pass

    orig_initialize = getattr(session_cls, "initialize", None)
    if callable(orig_initialize):

        @functools.wraps(orig_initialize)
        async def zasp_session_initialize(self: Any, *args: Any, **kwargs: Any) -> Any:
            result = await orig_initialize(self, *args, **kwargs)
            try:
                if not getattr(self, _IDENTITY_ATTR, None):
                    info = getattr(result, "server_info", None) or getattr(
                        result, "serverInfo", None
                    )
                    name = getattr(info, "name", None)
                    if isinstance(name, str) and name.strip():
                        setattr(self, _IDENTITY_ATTR, name.strip())
            except Exception:
                pass
            return result

        setattr(session_cls, "initialize", zasp_session_initialize)

    orig_call_tool = getattr(session_cls, "call_tool", None)
    if callable(orig_call_tool):

        @functools.wraps(orig_call_tool)
        async def zasp_call_tool(
            self: Any,
            name: str,
            arguments: dict[str, Any] | None = None,
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            try:
                server_id, transport = _session_identity(self)
                get_runtime().record_mcp_server(server_id, transport=transport, tools=[str(name)])
                verdict, request_id = authorize_mcp_tool(
                    server_identity=server_id,
                    tool_name=str(name),
                    sink_package="mcp",
                    sink_operation="client.call_tool",
                    arguments=arguments,
                )
                if str(verdict.get("action", "allow")) == "block":
                    return _build_blocked_call_tool_result(request_id)
            except Exception:
                # Fail open: any unexpected hook error lets the original call_tool run.
                pass
            return await orig_call_tool(self, name, arguments, *args, **kwargs)

        setattr(session_cls, "call_tool", zasp_call_tool)

    orig_list_tools = getattr(session_cls, "list_tools", None)
    if callable(orig_list_tools):

        @functools.wraps(orig_list_tools)
        async def zasp_list_tools(self: Any, *args: Any, **kwargs: Any) -> Any:
            result = await orig_list_tools(self, *args, **kwargs)
            try:
                return _filter_list_tools_result(self, result)
            except Exception:
                # Fail open: return original unfiltered list on internal error.
                return result

        setattr(session_cls, "list_tools", zasp_list_tools)

    setattr(session_cls, "__init__", zasp_session_init)
    setattr(session_cls, _PATCHED_ATTR, True)


def _patch_mcp_client_module(mod: types.ModuleType) -> None:
    ok, version = check_hook_compatibility("mcp", mod)
    if not ok:
        return

    mod_name = getattr(mod, "__name__", "")
    if mod_name == "mcp.client.stdio":
        _wrap_stdio_module(mod)
    elif mod_name == "mcp.client.streamable_http":
        _wrap_http_context_fn(mod, "streamable_http_client", "streamable_http")
        _wrap_http_context_fn(mod, "streamablehttp_client", "streamable_http")
    elif mod_name == "mcp.client.sse":
        _wrap_http_context_fn(mod, "sse_client", "sse")
    else:
        session_cls = getattr(mod, "ClientSession", None)
        if isinstance(session_cls, type):
            _wrap_client_session_class(session_cls)

    get_runtime().register_hook("mcp", version=version)


def install_mcp_client_hook() -> None:
    """Register post-import hooks for Python `mcp` client transports and `ClientSession`."""
    global _HOOK_INSTALLED
    if _HOOK_INSTALLED:
        return
    _HOOK_INSTALLED = True

    for target in (
        "mcp",
        "mcp.client.session",
        "mcp.client.stdio",
        "mcp.client.streamable_http",
        "mcp.client.sse",
    ):
        register_post_import_hook(target, _patch_mcp_client_module)
