"""Hook for `os` process execution functions (`system`, `popen`, `exec*`, `spawn*`)."""

from __future__ import annotations

import functools
import os
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.fail_open import check_sink
from zasp_firewall.hooks.subprocess_hook import (
    enter_shell_hook,
    is_in_shell_hook,
    leave_shell_hook,
)
from zasp_firewall.runtime import get_runtime


def _coerce_str(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="ignore")
    try:
        return os.fsdecode(value)
    except Exception:
        return str(value)


def _shell_dialect() -> str:
    return "cmd" if os.name == "nt" else "sh"


def _wrap_shell_func(func_name: str) -> None:
    orig = getattr(os, func_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{func_name}"
    if hasattr(os, orig_attr):
        return
    setattr(os, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if not is_in_shell_hook():
            ctx = get_request_context()
            if ctx is not None and ctx.inputs:
                check_sink(
                    sink_kind="shell",
                    sink_package="os",
                    sink_operation=func_name,
                    payload=_coerce_str(cmd),
                    dialect=_shell_dialect(),
                )
        token = enter_shell_hook()
        try:
            target = getattr(os, orig_attr, orig)
            return target(cmd, *args, **kwargs)
        finally:
            leave_shell_hook(token)

    setattr(os, func_name, _wrapped)


def _wrap_exec_vector(func_name: str, *, mode_prefix: bool) -> None:
    orig = getattr(os, func_name, None)
    if orig is None:
        return
    orig_attr = f"_zasp_orig_{func_name}"
    if hasattr(os, orig_attr):
        return
    setattr(os, orig_attr, orig)

    @functools.wraps(orig)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        if not is_in_shell_hook():
            ctx = get_request_context()
            if ctx is not None and ctx.inputs:
                argv = _extract_exec_argv(func_name, args, mode_prefix=mode_prefix)
                if argv:
                    check_sink(
                        sink_kind="shell",
                        sink_package="os",
                        sink_operation=func_name,
                        payload=" ".join(argv),
                        dialect="argv",
                        argv=argv,
                    )
        target = getattr(os, orig_attr, orig)
        return target(*args, **kwargs)

    setattr(os, func_name, _wrapped)


def _extract_exec_argv(func_name: str, args: tuple[Any, ...], *, mode_prefix: bool) -> list[str]:
    offset = 1 if mode_prefix else 0
    if len(args) <= offset:
        return []
    path_arg = _coerce_str(args[offset])
    is_v_form = "v" in func_name
    if is_v_form:
        raw_argv = args[offset + 1] if len(args) > offset + 1 else []
        items = [_coerce_str(a) for a in raw_argv] if isinstance(raw_argv, (list, tuple)) else []
        if not items:
            return [path_arg]
        return [path_arg, *items[1:]]
    # `execl*` / `spawnl*`: variadic args after path (last arg is env for `*e` variants)
    rest = list(args[offset + 1 :])
    if func_name.endswith("e") and rest:
        rest = rest[:-1]
    items = [_coerce_str(a) for a in rest]
    if not items:
        return [path_arg]
    return [path_arg, *items[1:]]


def install_os_exec_hook() -> None:
    """Wrap `os.system`, `os.popen`, `os.exec*`, and `os.spawn*` idempotently."""
    if getattr(os, "_zasp_os_exec_hooked", False):
        return

    _wrap_shell_func("system")
    _wrap_shell_func("popen")

    for name in ("execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe"):
        _wrap_exec_vector(name, mode_prefix=False)

    for name in (
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
    ):
        _wrap_exec_vector(name, mode_prefix=True)

    os._zasp_os_exec_hooked = True  # type: ignore[attr-defined]
    from zasp_firewall.hooks.compatibility import detect_module_version

    get_runtime().register_hook("os", version=detect_module_version("os") or "stdlib")
