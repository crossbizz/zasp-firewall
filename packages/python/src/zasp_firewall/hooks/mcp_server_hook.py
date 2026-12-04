"""MCP server-side handler hooks for Python `mcp` SDK (`MCPServer`, `FastMCP`, `Server`)."""

from __future__ import annotations

import contextvars
import functools
import types
from typing import Any

from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.mcp_guard import authorize_mcp_tool
from zasp_firewall.runtime import get_runtime

_HOOK_INSTALLED = False
_PATCHED_ATTR = "_zasp_mcp_server_hooked"
_IN_SERVER_CHECK: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_mcp_server_check",
    default=False,
)


def _server_identity(server: Any) -> str:
    name = getattr(server, "name", None)
    if isinstance(name, str) and name.strip():
        return name.strip()
    return "local-mcp-server"


def _build_blocked_call_tool_result(request_id: str) -> Any:
    """Return a normal MCP `CallToolResult(isError=True)` so callers receive a clean tool error."""
    import mcp.types as mcp_types

    message = f"MCP tool call blocked by firewall policy ({request_id})"
    text_block = mcp_types.TextContent(type="text", text=message)
    fields = getattr(mcp_types.CallToolResult, "model_fields", {})
    if "is_error" in fields:
        return mcp_types.CallToolResult(content=[text_block], is_error=True)
    return mcp_types.CallToolResult(content=[text_block], isError=True)


def _extract_tool_hints(
    server: Any,
    tool_name: str,
) -> tuple[bool | None, bool | None, bool | None]:
    """Read optional MCP `ToolAnnotations` hints for a registered tool without executing it."""
    try:
        manager = getattr(server, "_tool_manager", None)
        tools = getattr(manager, "_tools", None)
        tool = tools.get(tool_name) if isinstance(tools, dict) else None
        ann = getattr(tool, "annotations", None)
        if ann is None:
            return None, None, None
        ro = getattr(ann, "read_only_hint", None)
        if ro is None:
            ro = getattr(ann, "readOnlyHint", None)
        destr = getattr(ann, "destructive_hint", None)
        if destr is None:
            destr = getattr(ann, "destructiveHint", None)
        ow = getattr(ann, "open_world_hint", None)
        if ow is None:
            ow = getattr(ann, "openWorldHint", None)
        return (
            ro if isinstance(ro, bool) else None,
            destr if isinstance(destr, bool) else None,
            ow if isinstance(ow, bool) else None,
        )
    except Exception:
        return None, None, None


def _wrap_highlevel_server_class(server_cls: type[Any]) -> None:
    """Wrap `MCPServer.call_tool` (mcp 2.x) or `FastMCP.call_tool` (mcp 1.x)."""
    if getattr(server_cls, _PATCHED_ATTR, False):
        return
    orig_call_tool = getattr(server_cls, "call_tool", None)
    if not callable(orig_call_tool):
        return

    @functools.wraps(orig_call_tool)
    async def zasp_server_call_tool(
        self: Any,
        name: str,
        arguments: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        if _IN_SERVER_CHECK.get():
            return await orig_call_tool(self, name, arguments, *args, **kwargs)
        token = _IN_SERVER_CHECK.set(True)
        try:
            try:
                srv_id = _server_identity(self)
                get_runtime().record_mcp_server(srv_id, transport="http", tools=[str(name)])
                ro, destr, ow = _extract_tool_hints(self, str(name))
                verdict, request_id = authorize_mcp_tool(
                    server_identity=srv_id,
                    tool_name=str(name),
                    sink_package="mcp",
                    sink_operation="server.call_tool",
                    arguments=arguments,
                    read_only_hint=ro,
                    destructive_hint=destr,
                    open_world_hint=ow,
                )
                if str(verdict.get("action", "allow")) == "block":
                    return _build_blocked_call_tool_result(request_id)
            except Exception:
                # Fail open: let original tool handler run on internal error.
                pass
            return await orig_call_tool(self, name, arguments, *args, **kwargs)
        finally:
            _IN_SERVER_CHECK.reset(token)

    setattr(server_cls, "call_tool", zasp_server_call_tool)
    setattr(server_cls, _PATCHED_ATTR, True)


def _wrap_lowlevel_server_class(server_cls: type[Any]) -> None:
    """Wrap low-level `mcp.server.lowlevel.server.Server.add_request_handler` for `tools/call`."""
    if getattr(server_cls, _PATCHED_ATTR, False):
        return
    orig_add = getattr(server_cls, "add_request_handler", None)
    if not callable(orig_add):
        return

    @functools.wraps(orig_add)
    def zasp_add_request_handler(
        self: Any,
        method: str,
        params_type: Any,
        handler: Any,
    ) -> Any:
        wrapped_handler = handler
        if (
            method == "tools/call"
            and callable(handler)
            and not getattr(handler, _PATCHED_ATTR, False)
        ):
            # Avoid double-evaluating when `MCPServer` / `FastMCP` already hooks `call_tool`.
            bound_self = getattr(handler, "__self__", None)
            if not (bound_self is not None and getattr(type(bound_self), _PATCHED_ATTR, False)):

                @functools.wraps(handler)
                async def zasp_lowlevel_call_tool(ctx: Any, params: Any) -> Any:
                    if _IN_SERVER_CHECK.get():
                        return await handler(ctx, params)
                    token = _IN_SERVER_CHECK.set(True)
                    try:
                        try:
                            srv_id = _server_identity(self)
                            tool_name = str(getattr(params, "name", "") or "")
                            get_runtime().record_mcp_server(
                                srv_id,
                                transport="http",
                                tools=[tool_name] if tool_name else None,
                            )
                            arguments = getattr(params, "arguments", None)
                            verdict, request_id = authorize_mcp_tool(
                                server_identity=srv_id,
                                tool_name=tool_name,
                                sink_package="mcp",
                                sink_operation="server.call_tool",
                                arguments=arguments,
                            )
                            if str(verdict.get("action", "allow")) == "block":
                                return _build_blocked_call_tool_result(request_id)
                        except Exception:
                            pass
                        return await handler(ctx, params)
                    finally:
                        _IN_SERVER_CHECK.reset(token)

                setattr(zasp_lowlevel_call_tool, _PATCHED_ATTR, True)
                wrapped_handler = zasp_lowlevel_call_tool

        return orig_add(self, method, params_type, wrapped_handler)

    setattr(server_cls, "add_request_handler", zasp_add_request_handler)
    setattr(server_cls, _PATCHED_ATTR, True)


def _patch_mcp_server_module(mod: types.ModuleType) -> None:
    ok, version = check_hook_compatibility("mcp", mod)
    if not ok:
        return

    for cls_name in ("MCPServer", "FastMCP"):
        cls = getattr(mod, cls_name, None)
        if isinstance(cls, type):
            _wrap_highlevel_server_class(cls)

    low_cls = getattr(mod, "Server", None)
    if isinstance(low_cls, type):
        _wrap_lowlevel_server_class(low_cls)

    get_runtime().register_hook("mcp", version=version)


def install_mcp_server_hook() -> None:
    """Register post-import hooks for Python `mcp` server handler classes."""
    global _HOOK_INSTALLED
    if _HOOK_INSTALLED:
        return
    _HOOK_INSTALLED = True

    for target in (
        "mcp.server.mcpserver",
        "mcp.server.mcpserver.server",
        "mcp.server.fastmcp",
        "mcp.server.lowlevel.server",
        "mcp.server",
    ):
        register_post_import_hook(target, _patch_mcp_server_module)
