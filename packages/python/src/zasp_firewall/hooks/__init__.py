"""Sink and framework hook installers for Python."""

from zasp_firewall.hooks.fastapi_hook import install_fastapi_hook
from zasp_firewall.hooks.psycopg2_hook import install_psycopg2_hook
from zasp_firewall.hooks.sqlite3_hook import install_sqlite3_hook


def install_default_hooks() -> None:
    """Install M1 default Python hooks idempotently."""
    install_sqlite3_hook()
    install_psycopg2_hook()
    install_fastapi_hook()


__all__ = [
    "install_default_hooks",
    "install_fastapi_hook",
    "install_psycopg2_hook",
    "install_sqlite3_hook",
]
