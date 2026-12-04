"""Per-hook circuit breaker that isolates failing hooks without disabling other sinks."""

from __future__ import annotations

import threading
import time
from collections import deque

DEFAULT_FAILURE_THRESHOLD = 5
DEFAULT_WINDOW_SECONDS = 60.0


class HookCircuitBreaker:
    """Tracks consecutive internal errors/timeouts per hook inside a rolling time window."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        cooldown_seconds: float | None = None,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.window_seconds = max(1.0, float(window_seconds))
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._opened_at: dict[str, float] = {}

    def reset_lock_after_fork(self) -> None:
        """Recreate the internal lock in a forked child process to prevent deadlocks."""
        self._lock = threading.Lock()

    def _now(self, now: float | None) -> float:
        return time.monotonic() if now is None else now

    def is_open(self, hook_name: str, now: float | None = None) -> bool:
        """Return True if `hook_name`'s circuit is open (hook currently disabled)."""
        opened = self._opened_at.get(hook_name)
        if opened is None:
            return False
        if self.cooldown_seconds is None:
            return True
        current = self._now(now)
        if current - opened >= self.cooldown_seconds:
            with self._lock:
                if hook_name in self._opened_at and current - self._opened_at[hook_name] >= (
                    self.cooldown_seconds
                ):
                    self._opened_at.pop(hook_name, None)
                    self._failures.pop(hook_name, None)
            return False
        return True

    def record_failure(self, hook_name: str, now: float | None = None) -> bool:
        """Record an error/timeout for `hook_name`; return True if this tripped the circuit."""
        current = self._now(now)
        with self._lock:
            if hook_name in self._opened_at:
                if (
                    self.cooldown_seconds is not None
                    and current - self._opened_at[hook_name] >= self.cooldown_seconds
                ):
                    self._opened_at.pop(hook_name, None)
                    self._failures.pop(hook_name, None)
                else:
                    return False

            window = self._failures.setdefault(hook_name, deque())
            cutoff = current - self.window_seconds
            while window and window[0] < cutoff:
                window.popleft()
            window.append(current)

            if len(window) >= self.failure_threshold:
                self._opened_at[hook_name] = current
                return True
            return False

    def record_success(self, hook_name: str) -> None:
        """Reset consecutive failure tracking for a healthy hook."""
        if hook_name not in self._failures:
            return
        with self._lock:
            self._failures.pop(hook_name, None)

    def failure_count(self, hook_name: str) -> int:
        """Return currently tracked failures within the active window for `hook_name`."""
        with self._lock:
            window = self._failures.get(hook_name)
            return len(window) if window is not None else 0

    def disabled_hooks(self, now: float | None = None) -> list[str]:
        """Return sorted names of all hooks whose circuit is currently open."""
        current = self._now(now)
        candidates = list(self._opened_at.keys())
        return sorted(name for name in candidates if self.is_open(name, now=current))

    def reset(self, hook_name: str | None = None) -> None:
        """Reset one hook or all hooks back to closed (healthy) state."""
        with self._lock:
            if hook_name is None:
                self._failures.clear()
                self._opened_at.clear()
            else:
                self._failures.pop(hook_name, None)
                self._opened_at.pop(hook_name, None)
