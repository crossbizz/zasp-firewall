"""Auto-protection bootstrap loaded via `PYTHONPATH` by `zasp-firewall run -- <cmd>`."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

_BOOTSTRAPPED_FLAG = "_ZASP_FIREWALL_SITECUSTOMIZE_DONE"


def _chain_other_sitecustomize(this_dir: Path) -> None:
    """Load any downstream `sitecustomize.py` on `sys.path` after our bootstrap directory."""
    for entry in list(sys.path):
        try:
            candidate_dir = Path(entry).resolve()
        except OSError:
            continue
        if candidate_dir == this_dir:
            continue
        candidate = candidate_dir / "sitecustomize.py"
        if not candidate.is_file():
            continue
        try:
            spec = importlib.util.spec_from_file_location("_zasp_chained_sitecustomize", candidate)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
        except Exception:
            pass
        break


def _auto_protect() -> None:
    if os.environ.get("ZASP_FIREWALL_AUTO_PROTECT") != "1":
        return
    if getattr(sys, _BOOTSTRAPPED_FLAG, False):
        return
    setattr(sys, _BOOTSTRAPPED_FLAG, True)
    try:
        import zasp_firewall

        zasp_firewall.protect()
    except Exception:
        # Fail open: never prevent the user's application from starting.
        return


_THIS_DIR = Path(__file__).resolve().parent
_chain_other_sitecustomize(_THIS_DIR)
_auto_protect()
