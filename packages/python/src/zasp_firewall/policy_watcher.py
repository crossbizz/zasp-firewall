"""Live local policy file watcher (`zasp-firewall.toml`) with fail-safe reload."""

from __future__ import annotations

import atexit
import hashlib
import logging
import os
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from zasp_firewall.config import AgentConfig, log_safe

if TYPE_CHECKING:
    from zasp_firewall.runtime import FirewallRuntime

DEFAULT_POLICY_FILENAME = "zasp-firewall.toml"
DEFAULT_POLL_INTERVAL_S = 0.25


def resolve_policy_file_path(cfg: AgentConfig) -> Path | None:
    """Resolve `ZASP_FIREWALL_POLICY_FILE`, or `./zasp-firewall.toml` if present."""
    if cfg.policy_file:
        return Path(cfg.policy_file)
    default_path = Path.cwd() / DEFAULT_POLICY_FILENAME
    if default_path.is_file():
        return default_path
    return None


def _env_poll_interval_s(default_s: float = DEFAULT_POLL_INTERVAL_S) -> float:
    raw = os.environ.get("ZASP_POLICY_POLL_INTERVAL_MS", "").strip()
    if not raw:
        return default_s
    try:
        ms = float(raw)
        if ms > 0:
            return max(0.02, min(ms / 1000.0, 60.0))
    except ValueError:
        pass
    return default_s


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


class PolicyWatcher:
    """Watches a local TOML policy file off the request hot path and reloads on change."""

    def __init__(
        self,
        runtime: FirewallRuntime,
        path: Path,
        *,
        poll_interval_s: float | None = None,
    ) -> None:
        self._runtime = runtime
        self._path = Path(path)
        self._poll_interval_s = (
            poll_interval_s if poll_interval_s is not None else _env_poll_interval_s()
        )
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_seen_hash: str | None = None
        self._last_stat_sig: tuple[int, int] | None = None
        self._atexit_registered = False

        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    @property
    def path(self) -> Path:
        return self._path

    def _reset_after_fork(self) -> None:
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def seed_hash(self, content_hash: str | None) -> None:
        with self._lock:
            self._last_seen_hash = content_hash

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="zasp-firewall-policy-watcher",
                daemon=True,
            )
            self._thread.start()
            if not self._atexit_registered:
                atexit.register(self.stop)
                self._atexit_registered = True

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        with self._lock:
            self._thread = None

    def check_once(self) -> bool:
        """Read policy file if changed and reload atomically. Returns True on valid reload."""
        try:
            st = self._path.stat()
        except OSError:
            return False

        stat_sig = (st.st_mtime_ns, st.st_size)
        if st.st_size == 0:
            # Skip transient 0-byte state caused by non-atomic O_TRUNC writes.
            return False
        try:
            raw = self._path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            with self._lock:
                if self._last_stat_sig == stat_sig:
                    return False
                self._last_stat_sig = stat_sig
            self._runtime.record_policy_error(
                f"unable to read policy file '{self._path}': {exc}",
                source=f"file:{self._path}",
            )
            return False

        if not raw.strip():
            return False

        content_hash = sha256_text(raw)
        with self._lock:
            if content_hash == self._last_seen_hash:
                self._last_stat_sig = stat_sig
                return False
            self._last_seen_hash = content_hash
            self._last_stat_sig = stat_sig

        return self._runtime.try_apply_policy_toml(raw, source=f"file:{self._path}")

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception as exc:
                self._runtime.internal_errors += 1
                log_safe(
                    logging.WARNING,
                    f"zasp-firewall policy watcher error: {type(exc).__name__}",
                    token=self._runtime.config.zasp_token,
                )
            self._stop.wait(timeout=self._poll_interval_s)
