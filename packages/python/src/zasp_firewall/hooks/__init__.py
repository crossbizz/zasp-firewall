"""Sink and framework hook installers for Python."""

from zasp_firewall.hooks.anthropic_hook import install_anthropic_hook
from zasp_firewall.hooks.asyncpg_hook import install_asyncpg_hook
from zasp_firewall.hooks.bedrock_hook import install_bedrock_hook
from zasp_firewall.hooks.django_hook import install_django_hook
from zasp_firewall.hooks.fastapi_hook import install_fastapi_hook
from zasp_firewall.hooks.file_hook import install_file_open_hook
from zasp_firewall.hooks.flask_hook import install_flask_hook
from zasp_firewall.hooks.google_genai_hook import install_google_genai_hook
from zasp_firewall.hooks.langchain_hook import install_langchain_hook
from zasp_firewall.hooks.mcp_client_hook import install_mcp_client_hook
from zasp_firewall.hooks.mcp_server_hook import install_mcp_server_hook
from zasp_firewall.hooks.mistral_hook import install_mistral_hook
from zasp_firewall.hooks.motor_hook import install_motor_hook
from zasp_firewall.hooks.network_hook import install_network_hooks
from zasp_firewall.hooks.openai_hook import install_openai_hook
from zasp_firewall.hooks.os_exec_hook import install_os_exec_hook
from zasp_firewall.hooks.psycopg2_hook import install_psycopg2_hook
from zasp_firewall.hooks.psycopg_hook import install_psycopg_hook
from zasp_firewall.hooks.pymongo_hook import install_pymongo_hook
from zasp_firewall.hooks.pymysql_hook import install_pymysql_hook
from zasp_firewall.hooks.sqlite3_hook import install_sqlite3_hook
from zasp_firewall.hooks.subprocess_hook import install_subprocess_hook


def install_default_hooks() -> None:
    """Install all Python sink and framework hooks idempotently."""
    install_sqlite3_hook()
    install_psycopg2_hook()
    install_psycopg_hook()
    install_asyncpg_hook()
    install_pymysql_hook()
    install_pymongo_hook()
    install_motor_hook()
    install_subprocess_hook()
    install_os_exec_hook()
    install_file_open_hook()
    install_network_hooks()
    install_fastapi_hook()
    install_flask_hook()
    install_django_hook()
    install_openai_hook()
    install_anthropic_hook()
    install_bedrock_hook()
    install_google_genai_hook()
    install_mistral_hook()
    install_langchain_hook()
    install_mcp_client_hook()
    install_mcp_server_hook()


__all__ = [
    "install_anthropic_hook",
    "install_asyncpg_hook",
    "install_bedrock_hook",
    "install_default_hooks",
    "install_django_hook",
    "install_fastapi_hook",
    "install_file_open_hook",
    "install_flask_hook",
    "install_google_genai_hook",
    "install_langchain_hook",
    "install_mcp_client_hook",
    "install_mcp_server_hook",
    "install_mistral_hook",
    "install_motor_hook",
    "install_network_hooks",
    "install_openai_hook",
    "install_os_exec_hook",
    "install_psycopg2_hook",
    "install_psycopg_hook",
    "install_pymongo_hook",
    "install_pymysql_hook",
    "install_sqlite3_hook",
    "install_subprocess_hook",
]
