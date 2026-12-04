//! Individual token scanners for `sql_lexer`.

use super::{SqlDialect, SqlToken, SqlTokenKind};

pub(super) fn plain(kind: SqlTokenKind, start: usize, end: usize) -> SqlToken {
    SqlToken {
        kind,
        start,
        end,
        quote_open_len: 0,
        quote_close_len: 0,
    }
}

pub(super) fn is_dash_comment(bytes: &[u8], pos: usize, dialect: SqlDialect) -> bool {
    if dialect != SqlDialect::MySql {
        return true;
    }
    match bytes.get(pos + 2) {
        None => true,
        Some(&c) => c.is_ascii_whitespace() || c.is_ascii_control(),
    }
}

pub(super) fn lex_block_comment(bytes: &[u8], start: usize, nested: bool) -> (SqlToken, usize) {
    let len = bytes.len();
    let mut pos = start + 2;
    let mut depth = 1usize;

    while pos < len && depth > 0 {
        if nested && bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            depth += 1;
            pos += 2;
        } else if bytes[pos] == b'*' && pos + 1 < len && bytes[pos + 1] == b'/' {
            depth -= 1;
            pos += 2;
        } else {
            pos += 1;
        }
    }

    let kind = if depth == 0 {
        SqlTokenKind::Comment
    } else {
        SqlTokenKind::UnclosedComment
    };
    (plain(kind, start, pos), pos)
}

pub(super) fn lex_quoted(
    bytes: &[u8],
    start: usize,
    open_len: usize,
    quote: u8,
    backslash_escapes: bool,
    kind: SqlTokenKind,
) -> (SqlToken, usize) {
    let len = bytes.len();
    let mut pos = start + open_len;

    while pos < len {
        let c = bytes[pos];
        if backslash_escapes && c == b'\\' {
            pos = (pos + 2).min(len);
            continue;
        }
        if c == quote {
            if pos + 1 < len && bytes[pos + 1] == quote {
                pos += 2;
                continue;
            }
            let end = pos + 1;
            return (
                SqlToken {
                    kind,
                    start,
                    end,
                    quote_open_len: open_len.min(u16::MAX as usize) as u16,
                    quote_close_len: 1,
                },
                end,
            );
        }
        pos += 1;
    }

    (
        SqlToken {
            kind: SqlTokenKind::UnclosedQuote,
            start,
            end: len,
            quote_open_len: open_len.min(u16::MAX as usize) as u16,
            quote_close_len: 0,
        },
        len,
    )
}

pub(super) fn lex_bracket_ident(bytes: &[u8], start: usize) -> (SqlToken, usize) {
    let len = bytes.len();
    let mut pos = start + 1;
    while pos < len {
        if bytes[pos] == b']' {
            let end = pos + 1;
            return (
                SqlToken {
                    kind: SqlTokenKind::QuotedIdentifier,
                    start,
                    end,
                    quote_open_len: 1,
                    quote_close_len: 1,
                },
                end,
            );
        }
        pos += 1;
    }
    (
        SqlToken {
            kind: SqlTokenKind::UnclosedQuote,
            start,
            end: len,
            quote_open_len: 1,
            quote_close_len: 0,
        },
        len,
    )
}

pub(super) fn lex_dollar(
    bytes: &[u8],
    start: usize,
    dialect: SqlDialect,
) -> Option<(SqlToken, usize)> {
    let len = bytes.len();
    if start + 1 < len && bytes[start + 1].is_ascii_digit() {
        let mut pos = start + 2;
        while pos < len && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        return Some((plain(SqlTokenKind::Placeholder, start, pos), pos));
    }

    if !matches!(dialect, SqlDialect::Postgres | SqlDialect::Generic) {
        return None;
    }

    let mut tag_end = start + 1;
    if tag_end < len && bytes[tag_end] != b'$' {
        if !(bytes[tag_end].is_ascii_alphabetic() || bytes[tag_end] == b'_') {
            return None;
        }
        tag_end += 1;
        while tag_end < len && (bytes[tag_end].is_ascii_alphanumeric() || bytes[tag_end] == b'_') {
            tag_end += 1;
        }
    }
    if tag_end >= len || bytes[tag_end] != b'$' {
        return None;
    }

    let delim_end = tag_end + 1;
    let delim = &bytes[start..delim_end];
    let dlen = delim.len();
    let dlen_u16 = dlen.min(u16::MAX as usize) as u16;
    let mut pos = delim_end;
    while pos + dlen <= len {
        if &bytes[pos..pos + dlen] == delim {
            let end = pos + dlen;
            return Some((
                SqlToken {
                    kind: SqlTokenKind::StringLiteral,
                    start,
                    end,
                    quote_open_len: dlen_u16,
                    quote_close_len: dlen_u16,
                },
                end,
            ));
        }
        pos += 1;
    }

    Some((
        SqlToken {
            kind: SqlTokenKind::UnclosedQuote,
            start,
            end: len,
            quote_open_len: dlen_u16,
            quote_close_len: 0,
        },
        len,
    ))
}

pub(super) fn lex_placeholder(bytes: &[u8], start: usize) -> Option<(SqlToken, usize)> {
    let len = bytes.len();
    match bytes[start] {
        b'?' => Some((
            plain(SqlTokenKind::Placeholder, start, start + 1),
            start + 1,
        )),
        b'%' => {
            if start + 1 < len && bytes[start + 1] == b's' {
                let next = start + 2;
                let followed_by_ident =
                    next < len && (bytes[next].is_ascii_alphanumeric() || bytes[next] == b'_');
                if !followed_by_ident {
                    return Some((plain(SqlTokenKind::Placeholder, start, next), next));
                }
            }
            if start + 1 < len && bytes[start + 1] == b'(' {
                let mut pos = start + 2;
                while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                    pos += 1;
                }
                if pos > start + 2 && pos + 1 < len && bytes[pos] == b')' && bytes[pos + 1] == b's'
                {
                    return Some((plain(SqlTokenKind::Placeholder, start, pos + 2), pos + 2));
                }
            }
            None
        }
        b':' => {
            if start + 1 < len
                && bytes[start + 1] != b':'
                && (bytes[start + 1].is_ascii_alphabetic() || bytes[start + 1] == b'_')
            {
                let mut pos = start + 2;
                while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                    pos += 1;
                }
                return Some((plain(SqlTokenKind::Placeholder, start, pos), pos));
            }
            None
        }
        _ => None,
    }
}

pub(super) fn lex_number(bytes: &[u8], start: usize) -> (SqlToken, usize) {
    let len = bytes.len();
    let mut pos = start;
    if bytes[pos] == b'0' && pos + 1 < len && matches!(bytes[pos + 1], b'x' | b'X') {
        pos += 2;
        while pos < len && bytes[pos].is_ascii_hexdigit() {
            pos += 1;
        }
        return (plain(SqlTokenKind::Number, start, pos), pos);
    }
    while pos < len && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos + 1 < len && bytes[pos] == b'.' && bytes[pos + 1].is_ascii_digit() {
        pos += 2;
        while pos < len && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    if pos < len && matches!(bytes[pos], b'e' | b'E') {
        let mut exp_pos = pos + 1;
        if exp_pos < len && matches!(bytes[exp_pos], b'+' | b'-') {
            exp_pos += 1;
        }
        if exp_pos < len && bytes[exp_pos].is_ascii_digit() {
            pos = exp_pos + 1;
            while pos < len && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
        }
    }
    (plain(SqlTokenKind::Number, start, pos), pos)
}

pub(super) fn is_word_start(sql: &str, pos: usize) -> bool {
    let bytes = sql.as_bytes();
    let Some(&b) = bytes.get(pos) else {
        return false;
    };
    if b < 0x80 {
        return b.is_ascii_alphabetic() || b == b'_' || b == b'@';
    }
    let Some(ch) = sql.get(pos..).and_then(|s| s.chars().next()) else {
        return false;
    };
    ch.is_alphabetic()
}

pub(super) fn lex_word(sql: &str, start: usize) -> (SqlToken, usize) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut pos = start;
    while pos < len {
        let b = bytes[pos];
        if b < 0x80 {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'$') {
                pos += 1;
            } else {
                break;
            }
        } else if let Some(rest) = sql.get(pos..) {
            let mut progressed = false;
            for ch in rest.chars() {
                if ch.is_alphanumeric() || matches!(ch, '_' | '@' | '$') {
                    pos += ch.len_utf8();
                    progressed = true;
                } else {
                    break;
                }
            }
            if !progressed {
                break;
            }
            break;
        } else {
            break;
        }
    }
    if pos == start {
        pos = start + 1;
    }
    (plain(SqlTokenKind::Word, start, pos), pos)
}

pub(super) fn lex_punctuation(sql: &str, start: usize) -> (SqlToken, usize) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let b = bytes[start];
    match b {
        b';' => (plain(SqlTokenKind::Semicolon, start, start + 1), start + 1),
        b'(' => (plain(SqlTokenKind::LParen, start, start + 1), start + 1),
        b')' => (plain(SqlTokenKind::RParen, start, start + 1), start + 1),
        b',' => (plain(SqlTokenKind::Comma, start, start + 1), start + 1),
        _ => {
            if start + 1 < len {
                let pair = [b, bytes[start + 1]];
                if matches!(
                    &pair,
                    b"!=" | b"<>" | b"<=" | b">=" | b"||" | b"::" | b"->" | b"&&" | b"@>" | b"<@"
                ) {
                    return (plain(SqlTokenKind::Operator, start, start + 2), start + 2);
                }
            }
            let step = if b < 0x80 {
                1
            } else {
                sql.get(start..)
                    .and_then(|s| s.chars().next())
                    .map(char::len_utf8)
                    .unwrap_or(1)
            };
            (
                plain(SqlTokenKind::Operator, start, start + step),
                start + step,
            )
        }
    }
}
