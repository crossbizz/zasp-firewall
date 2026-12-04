"""LangChain tool execution hooks for Python (`langchain-core` BaseTool & StructuredTool)."""

from __future__ import annotations

import contextvars
import functools
import types
from collections.abc import Mapping
from typing import Any

from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.guardrail_scan import scan_text
from zasp_firewall.hooks.compatibility import check_hook_compatibility
from zasp_firewall.hooks.importer import register_post_import_hook
from zasp_firewall.mcp_guard import authorize_mcp_tool
from zasp_firewall.runtime import get_runtime

_HOOKED_ATTR = "_zasp_firewall_langchain_hooked"
_INSTALLED = False
_IN_LANGCHAIN_TOOL: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_langchain_tool",
    default=False,
)


def _scan_value(
    value: Any,
    *,
    direction: str,
    sink_operation: str,
    tool_name: str,
    depth: int = 0,
) -> Any:
    if depth > 8 or value is None:
        return value
    if isinstance(value, str):
        effective, _ = scan_text(
            direction=direction,
            text=value,
            sink_package="langchain-core",
            sink_operation=sink_operation,
            provider="langchain",
            model=tool_name,
        )
        return effective
    if isinstance(value, Mapping):
        if value.get("type") == "tool_call" and "args" in value:
            cloned = dict(value)
            cloned["args"] = _scan_value(
                cloned["args"],
                direction=direction,
                sink_operation=sink_operation,
                tool_name=tool_name,
                depth=depth + 1,
            )
            return cloned
        return {
            k: _scan_value(
                v,
                direction=direction,
                sink_operation=sink_operation,
                tool_name=tool_name,
                depth=depth + 1,
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _scan_value(
                item,
                direction=direction,
                sink_operation=sink_operation,
                tool_name=tool_name,
                depth=depth + 1,
            )
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            _scan_value(
                item,
                direction=direction,
                sink_operation=sink_operation,
                tool_name=tool_name,
                depth=depth + 1,
            )
            for item in value
        )
    content = getattr(value, "content", None)
    if isinstance(content, (str, list, dict)):
        model_copy = getattr(value, "model_copy", None)
        if callable(model_copy):
            try:
                cloned_msg = model_copy(deep=True)
                cloned_msg.content = _scan_value(
                    content,
                    direction=direction,
                    sink_operation=sink_operation,
                    tool_name=tool_name,
                    depth=depth + 1,
                )
                return cloned_msg
            except Exception:
                pass
    return value


def _authorize_tool_call(tool_obj: Any, operation: str) -> None:
    tool_name = str(getattr(tool_obj, "name", None) or type(tool_obj).__name__)
    description = getattr(tool_obj, "description", None)
    verdict, request_id = authorize_mcp_tool(
        server_identity="langchain",
        tool_name=tool_name,
        sink_package="langchain-core",
        sink_operation=f"server.langchain.{operation}",
        tool_description=description if isinstance(description, str) else None,
        arguments=None,
    )
    if str(verdict.get("action", "allow")) == "block":
        rule_id = str(verdict.get("rule_id") or "mcp.tool_role_denied")
        raise FirewallBlockedError(rule_id=rule_id, request_id=request_id)


def _guard_inputs(
    tool_obj: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    operation: str,
    first_arg_only: bool = False,
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    tool_name = str(getattr(tool_obj, "name", None) or type(tool_obj).__name__)
    _authorize_tool_call(tool_obj, operation)

    if first_arg_only:
        new_args = list(args)
        new_kwargs = dict(kwargs)
        if new_args:
            new_args[0] = _scan_value(
                new_args[0],
                direction="input",
                sink_operation=f"tool.{operation}.input",
                tool_name=tool_name,
            )
        elif "input" in new_kwargs:
            new_kwargs["input"] = _scan_value(
                new_kwargs["input"],
                direction="input",
                sink_operation=f"tool.{operation}.input",
                tool_name=tool_name,
            )
        elif "tool_input" in new_kwargs:
            new_kwargs["tool_input"] = _scan_value(
                new_kwargs["tool_input"],
                direction="input",
                sink_operation=f"tool.{operation}.input",
                tool_name=tool_name,
            )
        return tuple(new_args), new_kwargs

    safe_args = tuple(
        _scan_value(
            a,
            direction="input",
            sink_operation=f"tool.{operation}.input",
            tool_name=tool_name,
        )
        for a in args
    )
    safe_kwargs = {
        k: (
            v
            if k in {"run_manager", "callbacks", "config"}
            else _scan_value(
                v,
                direction="input",
                sink_operation=f"tool.{operation}.input",
                tool_name=tool_name,
            )
        )
        for k, v in kwargs.items()
    }
    return safe_args, safe_kwargs


def _guard_output(tool_obj: Any, output: Any, *, operation: str) -> Any:
    tool_name = str(getattr(tool_obj, "name", None) or type(tool_obj).__name__)
    return _scan_value(
        output,
        direction="tool_result",
        sink_operation=f"tool.{operation}.output",
        tool_name=tool_name,
    )


def _wrap_sync_method(
    cls: type[Any],
    method_name: str,
    *,
    first_arg_only: bool,
) -> None:
    if method_name not in cls.__dict__:
        return
    orig = cls.__dict__[method_name]
    if not callable(orig) or getattr(orig, _HOOKED_ATTR, False):
        return

    @functools.wraps(orig)
    def guarded_sync(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _IN_LANGCHAIN_TOOL.get():
            return orig(self, *args, **kwargs)
        tok = _IN_LANGCHAIN_TOOL.set(True)
        try:
            try:
                safe_args, safe_kwargs = _guard_inputs(
                    self, args, kwargs, operation=method_name, first_arg_only=first_arg_only
                )
            except FirewallBlockedError:
                raise
            except Exception:
                safe_args, safe_kwargs = args, kwargs

            result = orig(self, *safe_args, **safe_kwargs)
            try:
                return _guard_output(self, result, operation=method_name)
            except FirewallBlockedError:
                raise
            except Exception:
                return result
        finally:
            _IN_LANGCHAIN_TOOL.reset(tok)

    setattr(guarded_sync, _HOOKED_ATTR, True)
    setattr(cls, method_name, guarded_sync)


def _wrap_async_method(
    cls: type[Any],
    method_name: str,
    *,
    first_arg_only: bool,
) -> None:
    if method_name not in cls.__dict__:
        return
    orig = cls.__dict__[method_name]
    if not callable(orig) or getattr(orig, _HOOKED_ATTR, False):
        return

    @functools.wraps(orig)
    async def guarded_async(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _IN_LANGCHAIN_TOOL.get():
            return await orig(self, *args, **kwargs)
        tok = _IN_LANGCHAIN_TOOL.set(True)
        try:
            try:
                safe_args, safe_kwargs = _guard_inputs(
                    self, args, kwargs, operation=method_name, first_arg_only=first_arg_only
                )
            except FirewallBlockedError:
                raise
            except Exception:
                safe_args, safe_kwargs = args, kwargs

            result = await orig(self, *safe_args, **safe_kwargs)
            try:
                return _guard_output(self, result, operation=method_name)
            except FirewallBlockedError:
                raise
            except Exception:
                return result
        finally:
            _IN_LANGCHAIN_TOOL.reset(tok)

    setattr(guarded_async, _HOOKED_ATTR, True)
    setattr(cls, method_name, guarded_async)


def _wrap_tool_subclass(cls: type[Any]) -> None:
    _wrap_sync_method(cls, "_run", first_arg_only=False)
    _wrap_async_method(cls, "_arun", first_arg_only=False)


def _wrap_base_tools_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    supported, version = check_hook_compatibility("langchain-core", mod)
    if not supported:
        return

    base_tool = getattr(mod, "BaseTool", None)
    if base_tool is not None and not getattr(base_tool, _HOOKED_ATTR, False):
        _wrap_sync_method(base_tool, "invoke", first_arg_only=True)
        _wrap_async_method(base_tool, "ainvoke", first_arg_only=True)
        _wrap_sync_method(base_tool, "run", first_arg_only=True)
        _wrap_async_method(base_tool, "arun", first_arg_only=True)

        orig_init_sub = base_tool.__init_subclass__

        @classmethod  # type: ignore[misc]
        def guarded_init_subclass(cls: type[Any], **kwargs: Any) -> None:
            orig_init_sub.__func__(cls, **kwargs)  # type: ignore[attr-defined]
            _wrap_tool_subclass(cls)

        base_tool.__init_subclass__ = guarded_init_subclass  # type: ignore[assignment]

        for sub in base_tool.__subclasses__():
            _wrap_tool_subclass(sub)

        setattr(base_tool, _HOOKED_ATTR, True)

    setattr(mod, _HOOKED_ATTR, True)
    get_runtime().register_hook("langchain-core", version=version)


def _wrap_structured_tools_module(mod: types.ModuleType) -> None:
    if getattr(mod, _HOOKED_ATTR, False):
        return
    structured = getattr(mod, "StructuredTool", None)
    if structured is not None:
        _wrap_tool_subclass(structured)
    setattr(mod, _HOOKED_ATTR, True)


def install_langchain_hook() -> None:
    """Install post-import hooks for LangChain Core `BaseTool` and `StructuredTool`."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    register_post_import_hook("langchain_core.tools.base", _wrap_base_tools_module)
    register_post_import_hook("langchain_core.tools.structured", _wrap_structured_tools_module)
