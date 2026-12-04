"""Stdlib `sys.meta_path` post-import hook registry (zero third-party dependencies)."""

from __future__ import annotations

import importlib.abc
import importlib.machinery
import importlib.util
import sys
import types
from collections.abc import Callable
from typing import Any

PostImportCallback = Callable[[types.ModuleType], None]


class _PostImportLoader(importlib.abc.Loader):
    def __init__(self, orig_loader: Any, callbacks: list[PostImportCallback]) -> None:
        self._orig_loader = orig_loader
        self._callbacks = callbacks

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> types.ModuleType | None:
        if hasattr(self._orig_loader, "create_module"):
            return self._orig_loader.create_module(spec)
        return None

    def exec_module(self, module: types.ModuleType) -> None:
        self._orig_loader.exec_module(module)
        for cb in self._callbacks:
            try:
                cb(module)
            except Exception:
                # Fail open: a broken hook must never break importing user modules.
                continue


class _PostImportFinder(importlib.abc.MetaPathFinder):
    def __init__(self) -> None:
        self._hooks: dict[str, list[PostImportCallback]] = {}
        self._in_progress: set[str] = set()

    def register(self, module_name: str, callback: PostImportCallback) -> None:
        callbacks = self._hooks.setdefault(module_name, [])
        if callback not in callbacks:
            callbacks.append(callback)

    def find_spec(
        self,
        fullname: str,
        path: Any,
        target: types.ModuleType | None = None,
    ) -> importlib.machinery.ModuleSpec | None:
        callbacks = self._hooks.get(fullname)
        if not callbacks or fullname in self._in_progress:
            return None

        self._in_progress.add(fullname)
        try:
            for finder in sys.meta_path:
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(fullname, path, target)
                if spec is not None and spec.loader is not None:
                    spec.loader = _PostImportLoader(spec.loader, list(callbacks))
                    return spec
            return None
        finally:
            self._in_progress.discard(fullname)


_FINDER: _PostImportFinder | None = None


def register_post_import_hook(module_name: str, callback: PostImportCallback) -> None:
    """Invoke `callback(module)` now if loaded, or right after `module_name` is imported."""
    global _FINDER
    if _FINDER is None:
        _FINDER = _PostImportFinder()
        sys.meta_path.insert(0, _FINDER)

    _FINDER.register(module_name, callback)

    existing = sys.modules.get(module_name)
    if existing is not None:
        try:
            callback(existing)
        except Exception:
            return
