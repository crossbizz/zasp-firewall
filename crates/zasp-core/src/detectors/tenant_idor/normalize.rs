//! Lexical placeholder normalizer and dialect dispatcher for `sqlparser`.
//!
//! Converts DB-API `%s` / `%(name)s` and positional `?` placeholders outside string literals
//! and comments into numbered `$1`, `$2`, ... / `:name` placeholders so `sqlparser` parses
//! Postgres, MySQL, and SQLite parameterized queries cleanly while preserving exact 1-based
//! positional parameter indices. Zero panics, zero I/O, WASM-safe.

use sqlparser::ast::Statement;
use sqlparser::dialect::{Dialect, GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;

/// Normalize DB-API and unnumbered positional placeholders outside quotes/comments.
pub(crate) fn normalize_sql_placeholders(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len.saturating_add(16));
    let mut i = 0_usize;
    let mut next_pos = 1_usize;

    while i < len {
        let b = bytes[i];

        // Single-line `--` comment
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if let Some(seg) = sql.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Block `/* ... */` comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            if let Some(seg) = sql.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Single-quoted string literal (`'...'` with `''` or `\'` escapes)
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = sql.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Double-quoted or backtick identifier
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = sql.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Positional `?` placeholder (skip if already numbered like `?1`)
        if b == b'?' {
            let next_is_digit = bytes.get(i + 1).is_some_and(u8::is_ascii_digit);
            if !next_is_digit {
                out.push('$');
                out.push_str(&next_pos.to_string());
                next_pos = next_pos.saturating_add(1);
                i += 1;
                continue;
            }
        }

        // DB-API `%s` or `%(name)s` placeholder (skip `%%` escaped literal)
        if b == b'%' {
            if bytes.get(i + 1) == Some(&b'%') {
                out.push_str("%%");
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b's')
                && !bytes
                    .get(i + 2)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                out.push('$');
                out.push_str(&next_pos.to_string());
                next_pos = next_pos.saturating_add(1);
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'(') {
                if let Some((name, end_idx)) = parse_pyformat_named(bytes, i + 2) {
                    out.push(':');
                    out.push_str(name);
                    i = end_idx;
                    continue;
                }
            }
        }

        // Advance one UTF-8 char safely
        if let Some(ch) = sql.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn parse_pyformat_named(bytes: &[u8], start: usize) -> Option<(&str, usize)> {
    let mut j = start;
    while j < bytes.len() && bytes[j] != b')' {
        let c = bytes[j];
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        j += 1;
    }
    if j == start || bytes.get(j) != Some(&b')') || bytes.get(j + 1) != Some(&b's') {
        return None;
    }
    let name = std::str::from_utf8(bytes.get(start..j)?).ok()?;
    Some((name, j + 2))
}

/// Parse normalized SQL into `sqlparser` AST statements using the dialect matching `dialect`.
pub(crate) fn parse_statements(sql: &str, dialect: Option<&str>) -> Option<Vec<Statement>> {
    let normalized = normalize_sql_placeholders(sql);
    let dialect_key = dialect.unwrap_or("").trim().to_ascii_lowercase();
    let dialect_impl: Box<dyn Dialect> = match dialect_key.as_str() {
        "postgres" | "postgresql" | "pg" => Box::new(PostgreSqlDialect {}),
        "mysql" | "mariadb" => Box::new(MySqlDialect {}),
        "sqlite" | "sqlite3" => Box::new(SQLiteDialect {}),
        _ => Box::new(GenericDialect {}),
    };
    let parsed = Parser::parse_sql(dialect_impl.as_ref(), &normalized).ok()?;
    if parsed.is_empty() {
        return None;
    }
    Some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dbapi_and_question_placeholders_outside_strings() {
        let q = "SELECT * FROM orders WHERE note = 'what? %s' AND id = ? AND tenant_id = ?";
        assert_eq!(
            normalize_sql_placeholders(q),
            "SELECT * FROM orders WHERE note = 'what? %s' AND id = $1 AND tenant_id = $2"
        );
        let pg = "SELECT * FROM orders WHERE tenant_id = %(tid)s AND id = %(id)s";
        assert_eq!(
            normalize_sql_placeholders(pg),
            "SELECT * FROM orders WHERE tenant_id = :tid AND id = :id"
        );
        let my = "SELECT * FROM orders WHERE tenant_id = %s AND status = %s";
        assert_eq!(
            normalize_sql_placeholders(my),
            "SELECT * FROM orders WHERE tenant_id = $1 AND status = $2"
        );
    }
}
