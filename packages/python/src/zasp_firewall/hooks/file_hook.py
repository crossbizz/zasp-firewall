"""Hook for Python filesystem open APIs (`builtins.open`, `io.open`, `os.open`, `pathlib.Path`)."""

from __future__ import annotations

import builtins
import contextvars
import functools
import io
import os
import pathlib
from typing import Any

from zasp_firewall.context import get_request_context, is_bypassing_hooks
from zasp_firewall.fail_open import check_sink
from zasp_firewall.runtime import get_runtime

_IN_FILE_HOOK: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_file_hook",
    default=False,
)


def _path_dialect() -> str:
    return "windows" if os.name == "nt" else "posix"


def _coerce_path(file_arg: Any) -> str | None:
    if isinstance(file_arg, int):
        return None
    if isinstance(file_arg, str):
        return file_arg
    if isinstance(file_arg, (bytes, bytearray)):
        return file_arg.decode("utf-8", errors="ignore")
    try:
        return os.fsdecode(file_arg)
    except Exception:
        return None


def _check_path_sink(file_arg: Any, *, package: str, operation: str) -> None:
    if _IN_FILE_HOOK.get() or is_bypassing_hooks():
        return
    ctx = get_request_context()
    if ctx is None or not ctx.inputs:
        return
    path_str = _coerce_path(file_arg)
    if not path_str:
        return
    check_sink(
        sink_kind="path",
        sink_package=package,
        sink_operation=operation,
        payload=path_str,
        dialect=_path_dialect(),
    )


def _wrap_open_fn(container: Any, attr: str, *, package: str, operation: str) -> None:
    orig = getattr(container, attr, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{attr}"
    if hasattr(container, orig_attr):
        return
    setattr(container, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(file: Any, *args: Any, **kwargs: Any) -> Any:
        _check_path_sink(file, package=package, operation=operation)
        token = _IN_FILE_HOOK.set(True)
        try:
            target = getattr(container, orig_attr, orig)
            return target(file, *args, **kwargs)
        finally:
            _IN_FILE_HOOK.reset(token)

    setattr(container, attr, _wrapped)


def _wrap_pathlib_method(method_name: str) -> None:
    cls = pathlib.Path
    orig = getattr(cls, method_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{method_name}"
    if hasattr(cls, orig_attr):
        return
    setattr(cls, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(self: pathlib.Path, *args: Any, **kwargs: Any) -> Any:
        _check_path_sink(self, package="pathlib", operation=f"Path.{method_name}")
        token = _IN_FILE_HOOK.set(True)
        try:
            target = getattr(cls, orig_attr, orig)
            return target(self, *args, **kwargs)
        finally:
            _IN_FILE_HOOK.reset(token)

    setattr(cls, method_name, _wrapped)


def install_file_open_hook() -> None:
    """Wrap `builtins.open`, `io.open`, `os.open`, and `pathlib.Path` I/O methods idempotently."""
    if getattr(builtins, "_zasp_file_hooked", False):
        return

    _wrap_open_fn(builtins, "open", package="builtins", operation="open")
    _wrap_open_fn(io, "open", package="io", operation="open")
    _wrap_open_fn(os, "open", package="os", operation="open")

    for method_name in ("open", "read_text", "read_bytes", "write_text", "write_bytes"):
        _wrap_pathlib_method(method_name)

    builtins._zasp_file_hooked = True  # type: ignore[attr-defined]
    from zasp_firewall.hooks.compatibility import detect_module_version

    get_runtime().register_hook("file_open", version=detect_module_version("file_open") or "stdlib")
