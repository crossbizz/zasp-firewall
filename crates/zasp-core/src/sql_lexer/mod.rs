//! Dialect-aware SQL tokenizer for Postgres, MySQL, and SQLite.
//!
//! Panic-free, UTF-8 safe, linear time, and zero `unsafe`.

mod scanners;

use scanners::{
    is_dash_comment, is_word_start, lex_block_comment, lex_bracket_ident, lex_dollar, lex_number,
    lex_placeholder, lex_punctuation, lex_quoted, lex_word, plain,
};

/// SQL dialect controlling comment, quoting, and escape syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    Postgres,
    MySql,
    Sqlite,
    Generic,
}

impl SqlDialect {
    /// Resolve a driver or dialect string to a `SqlDialect`.
    pub fn parse(dialect: Option<&str>) -> Self {
        let Some(raw) = dialect else {
            return Self::Generic;
        };
        let t = raw.trim();
        if t.eq_ignore_ascii_case("postgres")
            || t.eq_ignore_ascii_case("postgresql")
            || t.eq_ignore_ascii_case("pg")
            || t.eq_ignore_ascii_case("psycopg")
            || t.eq_ignore_ascii_case("psycopg2")
            || t.eq_ignore_ascii_case("asyncpg")
        {
            Self::Postgres
        } else if t.eq_ignore_ascii_case("mysql")
            || t.eq_ignore_ascii_case("mariadb")
            || t.eq_ignore_ascii_case("pymysql")
            || t.eq_ignore_ascii_case("mysql2")
        {
            Self::MySql
        } else if t.eq_ignore_ascii_case("sqlite")
            || t.eq_ignore_ascii_case("sqlite3")
            || t.eq_ignore_ascii_case("better-sqlite3")
        {
            Self::Sqlite
        } else {
            Self::Generic
        }
    }
}

/// Classification of a single SQL lexical token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlTokenKind {
    StringLiteral,
    UnclosedQuote,
    Number,
    QuotedIdentifier,
    Word,
    Placeholder,
    Semicolon,
    LParen,
    RParen,
    Comma,
    Operator,
    Comment,
    UnclosedComment,
}

/// A lexical SQL token with exact byte offsets and delimiter lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlToken {
    pub kind: SqlTokenKind,
    pub quote_open_len: u16,
    pub quote_close_len: u16,
    pub start: usize,
    pub end: usize,
}

impl SqlToken {
    /// Start byte offset of a quoted token's interior (past opening delimiter).
    pub fn interior_start(&self) -> usize {
        self.start.saturating_add(usize::from(self.quote_open_len))
    }

    /// End byte offset of a quoted token's interior (before closing delimiter).
    pub fn interior_end(&self) -> usize {
        self.end.saturating_sub(usize::from(self.quote_close_len))
    }

    /// Return the exact source slice for this token.
    pub fn text<'a>(&self, sql: &'a str) -> &'a str {
        sql.get(self.start..self.end).unwrap_or("")
    }
}

/// Tokenize `sql` according to `dialect`. Never panics on arbitrary UTF-8 input.
pub fn tokenize(sql: &str, dialect: SqlDialect) -> Vec<SqlToken> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity((len / 4).min(1024));
    let mut pos = 0usize;
    let mut in_mysql_conditional = false;

    while pos < len {
        let b = bytes[pos];
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        if in_mysql_conditional && b == b'*' && pos + 1 < len && bytes[pos + 1] == b'/' {
            tokens.push(plain(SqlTokenKind::Comment, pos, pos + 2));
            pos += 2;
            in_mysql_conditional = false;
            continue;
        }

        if b == b'-'
            && pos + 1 < len
            && bytes[pos + 1] == b'-'
            && is_dash_comment(bytes, pos, dialect)
        {
            let start = pos;
            pos += 2;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            tokens.push(plain(SqlTokenKind::Comment, start, pos));
            continue;
        }

        if b == b'#' && matches!(dialect, SqlDialect::MySql | SqlDialect::Generic) {
            let start = pos;
            pos += 1;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            tokens.push(plain(SqlTokenKind::Comment, start, pos));
            continue;
        }

        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            if matches!(dialect, SqlDialect::MySql) && pos + 2 < len && bytes[pos + 2] == b'!' {
                let start = pos;
                pos += 3;
                while pos < len && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                tokens.push(plain(SqlTokenKind::Comment, start, pos));
                in_mysql_conditional = true;
                continue;
            }
            let (tok, next_pos) = lex_block_comment(bytes, pos, dialect == SqlDialect::Postgres);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if matches!(b, b'e' | b'E' | b'x' | b'X' | b'b' | b'B' | b'n' | b'N')
            && pos + 1 < len
            && bytes[pos + 1] == b'\''
        {
            let backslash_escapes = (matches!(b, b'e' | b'E')
                && matches!(dialect, SqlDialect::Postgres | SqlDialect::Generic))
                || dialect == SqlDialect::MySql;
            let (tok, next_pos) = lex_quoted(
                bytes,
                pos,
                2,
                b'\'',
                backslash_escapes,
                SqlTokenKind::StringLiteral,
            );
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b == b'\'' {
            let (tok, next_pos) = lex_quoted(
                bytes,
                pos,
                1,
                b'\'',
                dialect == SqlDialect::MySql,
                SqlTokenKind::StringLiteral,
            );
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b == b'"' {
            let (kind, backslash_escapes) = if dialect == SqlDialect::MySql {
                (SqlTokenKind::StringLiteral, true)
            } else {
                (SqlTokenKind::QuotedIdentifier, false)
            };
            let (tok, next_pos) = lex_quoted(bytes, pos, 1, b'"', backslash_escapes, kind);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b == b'`' && !matches!(dialect, SqlDialect::Postgres) {
            let (tok, next_pos) =
                lex_quoted(bytes, pos, 1, b'`', false, SqlTokenKind::QuotedIdentifier);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b == b'[' && dialect == SqlDialect::Sqlite {
            let (tok, next_pos) = lex_bracket_ident(bytes, pos);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b == b'$' {
            if let Some((tok, next_pos)) = lex_dollar(bytes, pos, dialect) {
                tokens.push(tok);
                pos = next_pos;
                continue;
            }
        }

        if let Some((tok, next_pos)) = lex_placeholder(bytes, pos) {
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if b.is_ascii_digit() {
            let (tok, next_pos) = lex_number(bytes, pos);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        if is_word_start(sql, pos) {
            let (tok, next_pos) = lex_word(sql, pos);
            tokens.push(tok);
            pos = next_pos;
            continue;
        }

        let (tok, next_pos) = lex_punctuation(sql, pos);
        tokens.push(tok);
        pos = next_pos;
    }

    tokens
}
