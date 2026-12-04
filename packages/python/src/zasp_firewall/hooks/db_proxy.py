"""DB-API 2.0 Connection and Cursor proxy wrappers for C-extension database drivers."""

from __future__ import annotations

from typing import Any

from zasp_firewall.fail_open import check_sink
from zasp_firewall.runtime import get_runtime
from zasp_firewall.tenant_idor import check_tenant_idor, extract_dbapi_params


def _extract_sql_text(sql: Any, conn: Any) -> str:
    """Safely coerce a SQL query argument (str, bytes, psycopg2 Composable) to str."""
    if isinstance(sql, str):
        return sql
    if isinstance(sql, (bytes, bytearray)):
        return sql.decode("utf-8", errors="ignore")
    if hasattr(sql, "as_string"):
        try:
            return str(sql.as_string(conn))
        except Exception:
            return ""
    return str(sql) if sql is not None else ""


class ProxiedCursor:
    """Transparent DB-API cursor proxy checking SQL queries via `zasp-core` before execution."""

    def __init__(
        self,
        cursor: Any,
        conn: Any,
        *,
        package: str,
        dialect: str,
    ) -> None:
        self._cursor = cursor
        self._conn = conn
        self._package = package
        self._dialect = dialect

    def execute(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="cursor.execute",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(args, kwargs)
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="cursor.execute",
                params=pos,
                named_params=named,
            )
        return self._cursor.execute(sql, *args, **kwargs)

    def executemany(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="cursor.executemany",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="cursor.executemany",
            )
        return self._cursor.executemany(sql, *args, **kwargs)

    def executescript(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="cursor.executescript",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="cursor.executescript",
            )
        return self._cursor.executescript(sql, *args, **kwargs)

    def __iter__(self) -> Any:
        return iter(self._cursor)

    def __next__(self) -> Any:
        return next(self._cursor)

    def __enter__(self) -> ProxiedCursor:
        if hasattr(self._cursor, "__enter__"):
            self._cursor.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if hasattr(self._cursor, "__exit__"):
            return self._cursor.__exit__(exc_type, exc_val, exc_tb)
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in {"_cursor", "_conn", "_package", "_dialect"}:
            object.__setattr__(self, name, value)
        else:
            setattr(self._cursor, name, value)


class ProxiedConnection:
    """Transparent DB-API connection proxy returning `ProxiedCursor` instances."""

    def __init__(self, conn: Any, *, package: str, dialect: str) -> None:
        self._conn = conn
        self._package = package
        self._dialect = dialect

    def cursor(self, *args: Any, **kwargs: Any) -> ProxiedCursor:
        raw_cursor = self._conn.cursor(*args, **kwargs)
        return ProxiedCursor(
            raw_cursor,
            self._conn,
            package=self._package,
            dialect=self._dialect,
        )

    def execute(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="connection.execute",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            pos, named = extract_dbapi_params(args, kwargs)
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="connection.execute",
                params=pos,
                named_params=named,
            )
        return self._conn.execute(sql, *args, **kwargs)

    def executemany(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="connection.executemany",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="connection.executemany",
            )
        return self._conn.executemany(sql, *args, **kwargs)

    def executescript(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        text = _extract_sql_text(sql, self._conn)
        check_sink(
            sink_kind="sql",
            sink_package=self._package,
            sink_operation="connection.executescript",
            payload=text,
            dialect=self._dialect,
        )
        if get_runtime().has_tenant_idor_rules:
            check_tenant_idor(
                sql=text,
                dialect=self._dialect,
                sink_package=self._package,
                sink_operation="connection.executescript",
            )
        return self._conn.executescript(sql, *args, **kwargs)

    def __enter__(self) -> ProxiedConnection:
        if hasattr(self._conn, "__enter__"):
            self._conn.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if hasattr(self._conn, "__exit__"):
            return self._conn.__exit__(exc_type, exc_val, exc_tb)
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in {"_conn", "_package", "_dialect"}:
            object.__setattr__(self, name, value)
        else:
            setattr(self._conn, name, value)
