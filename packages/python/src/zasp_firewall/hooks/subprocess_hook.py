"""Hook for `subprocess` execution (`Popen`, `run`, `call`, `check_call`, `check_output`)."""

from __future__ import annotations

import contextvars
import functools
import inspect
import os
import subprocess
from typing import Any

from zasp_firewall.context import get_request_context
from zasp_firewall.fail_open import check_sink
from zasp_firewall.runtime import get_runtime

_IN_SHELL_HOOK: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zasp_firewall_in_shell_hook",
    default=False,
)


def is_in_shell_hook() -> bool:
    return _IN_SHELL_HOOK.get()


def enter_shell_hook() -> contextvars.Token[bool]:
    return _IN_SHELL_HOOK.set(True)


def leave_shell_hook(token: contextvars.Token[bool]) -> None:
    _IN_SHELL_HOOK.reset(token)


def _coerce_arg_str(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="ignore")
    try:
        return os.fsdecode(value)
    except Exception:
        return str(value)


def _extract_shell_flag(args: tuple[Any, ...], kwargs: dict[str, Any]) -> bool:
    if "shell" in kwargs:
        return bool(kwargs["shell"])
    # `Popen.__init__(self, args, bufsize=-1, executable=None, stdin=None, stdout=None,
    # stderr=None, preexec_fn=None, close_fds=True, shell=False, ...)` -> index 8 after self.
    if len(args) > 8:
        return bool(args[8])
    return False


def _default_shell_dialect() -> str:
    return "cmd" if os.name == "nt" else "sh"


def install_subprocess_hook() -> None:
    """Wrap `subprocess.Popen.__init__` idempotently (covers `run`, `call`, `check_output`)."""
    popen_cls = subprocess.Popen
    if getattr(popen_cls, "_zasp_subprocess_hooked", False):
        return

    orig_init = popen_cls.__init__
    popen_cls._zasp_orig_init = orig_init  # type: ignore[attr-defined]
    _ = inspect.signature(orig_init)

    @functools.wraps(orig_init)
    def _wrapped_init(self: Any, *args: Any, **kwargs: Any) -> None:
        if not _IN_SHELL_HOOK.get():
            ctx = get_request_context()
            if ctx is not None and ctx.inputs:
                cmd_args = args[0] if args else kwargs.get("args")
                if cmd_args is not None:
                    use_shell = _extract_shell_flag(args, kwargs)
                    if use_shell:
                        if isinstance(cmd_args, (list, tuple)):
                            cmd_str = _coerce_arg_str(cmd_args[0]) if cmd_args else ""
                        else:
                            cmd_str = _coerce_arg_str(cmd_args)
                        check_sink(
                            sink_kind="shell",
                            sink_package="subprocess",
                            sink_operation="Popen",
                            payload=cmd_str,
                            dialect=_default_shell_dialect(),
                        )
                    else:
                        if isinstance(cmd_args, (list, tuple)):
                            argv = [_coerce_arg_str(item) for item in cmd_args]
                        else:
                            argv = [_coerce_arg_str(cmd_args)]
                        check_sink(
                            sink_kind="shell",
                            sink_package="subprocess",
                            sink_operation="Popen",
                            payload=" ".join(argv),
                            dialect="argv",
                            argv=argv,
                        )
        target = getattr(popen_cls, "_zasp_orig_init", orig_init)
        target(self, *args, **kwargs)

    popen_cls.__init__ = _wrapped_init  # type: ignore[method-assign]
    popen_cls._zasp_subprocess_hooked = True  # type: ignore[attr-defined]
    from zasp_firewall.hooks.compatibility import detect_module_version

    get_runtime().register_hook(
        "subprocess", version=detect_module_version("subprocess") or "stdlib"
    )
