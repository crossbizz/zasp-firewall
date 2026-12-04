//! Low-level byte scanners for shell operators, redirections, words, quotes, and expansions.

use super::{ShellDialect, ShellToken, ShellTokenKind};

pub(crate) fn try_scan_operator_or_redirect(
    bytes: &[u8],
    i: usize,
    dialect: ShellDialect,
) -> Option<(ShellTokenKind, usize)> {
    let b = *bytes.get(i)?;
    let next = bytes.get(i + 1).copied();

    // Process substitution `<(...)` / `>(...)` in POSIX shells.
    if dialect.is_posix() && (b == b'<' || b == b'>') && next == Some(b'(') {
        let end = scan_balanced_parens(bytes, i + 1, dialect);
        return Some((ShellTokenKind::Subshell, end));
    }

    // Numeric fd redirect like `2>`, `2>>`, `1>&2`.
    if b.is_ascii_digit() && matches!(next, Some(b'>' | b'<')) {
        let after = scan_redirect_tail(bytes, i + 1);
        return Some((ShellTokenKind::Redirect, after));
    }

    match b {
        b';' if dialect != ShellDialect::Cmd => {
            let end = if next == Some(b';') { i + 2 } else { i + 1 };
            Some((ShellTokenKind::Operator, end))
        }
        b'|' => {
            let end = if matches!(next, Some(b'|' | b'&')) {
                i + 2
            } else {
                i + 1
            };
            Some((ShellTokenKind::Operator, end))
        }
        b'&' => {
            if next == Some(b'>') && dialect.is_posix() {
                let end = scan_redirect_tail(bytes, i + 1);
                Some((ShellTokenKind::Redirect, end))
            } else if next == Some(b'&') {
                Some((ShellTokenKind::Operator, i + 2))
            } else {
                Some((ShellTokenKind::Operator, i + 1))
            }
        }
        b'>' | b'<' => Some((ShellTokenKind::Redirect, scan_redirect_tail(bytes, i))),
        _ => None,
    }
}

fn scan_redirect_tail(bytes: &[u8], i: usize) -> usize {
    let b = bytes.get(i).copied().unwrap_or(0);
    let next = bytes.get(i + 1).copied();
    let third = bytes.get(i + 2).copied();
    if b == b'<' && next == Some(b'<') && third == Some(b'<') {
        return i + 3;
    }
    if (b == b'>' && matches!(next, Some(b'>' | b'&' | b'|')))
        || (b == b'<' && matches!(next, Some(b'<' | b'&' | b'>')))
    {
        return i + 2;
    }
    i + 1
}

pub(crate) fn scan_word(bytes: &[u8], start: usize, dialect: ShellDialect) -> (ShellToken, usize) {
    let len = bytes.len();
    let mut i = start;
    let mut expansions = Vec::new();
    let mut unclosed = false;
    let mut all_safe_single = true;
    let mut saw_segment = false;
    let starts_with_quote = matches!(bytes.get(start), Some(b'\'' | b'"'));

    while i < len {
        let b = bytes[i];
        if is_word_terminator(bytes, i, dialect) {
            break;
        }
        saw_segment = true;
        if b == b'\'' && dialect != ShellDialect::Cmd {
            let (end, closed) = scan_single_quote(bytes, i);
            if !closed {
                unclosed = true;
            }
            i = end;
            continue;
        }
        if b == b'"' {
            let seg_start = i;
            let (end, closed, seg_expansions) = scan_double_quote(bytes, i, dialect);
            if !closed {
                unclosed = true;
            }
            // Allow `shlex.quote`'s `"'"` literal apostrophe segment inside safe single-quoted words.
            let is_shlex_apostrophe =
                closed && end == seg_start + 3 && bytes.get(seg_start + 1) == Some(&b'\'');
            if !is_shlex_apostrophe || !seg_expansions.is_empty() {
                all_safe_single = false;
            }
            expansions.extend(seg_expansions);
            i = end;
            continue;
        }
        if dialect.is_posix() && b == b'\\' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }

        all_safe_single = false;
        let (next_i, seg_unclosed) = scan_unquoted_byte(bytes, i, dialect, &mut expansions);
        if seg_unclosed {
            unclosed = true;
        }
        i = next_i;
    }

    let ends_with_quote = i > start && matches!(bytes.get(i - 1), Some(b'\'' | b'"'));
    let kind = if unclosed {
        ShellTokenKind::UnclosedQuote
    } else {
        ShellTokenKind::Word
    };

    (
        ShellToken {
            kind,
            start,
            end: i,
            fully_single_quoted: saw_segment
                && all_safe_single
                && !unclosed
                && expansions.is_empty(),
            starts_with_quote,
            ends_with_quote,
            expansions,
        },
        i,
    )
}

fn scan_unquoted_byte(
    bytes: &[u8],
    i: usize,
    dialect: ShellDialect,
    expansions: &mut Vec<(usize, usize)>,
) -> (usize, bool) {
    let len = bytes.len();
    let b = bytes[i];
    if (dialect.is_posix() && b == b'\\')
        || (dialect == ShellDialect::Cmd && b == b'^')
        || (dialect == ShellDialect::PowerShell && b == b'`')
    {
        return ((i + 2).min(len), false);
    }
    if dialect.is_posix() && b == b'`' {
        let (end, closed) = scan_backticks(bytes, i);
        expansions.push((i, end));
        return (end, !closed);
    }
    if (dialect.is_posix() || dialect == ShellDialect::PowerShell)
        && b == b'$'
        && bytes.get(i + 1) == Some(&b'(')
    {
        let end = scan_balanced_parens(bytes, i + 1, dialect);
        expansions.push((i, end));
        return (end, false);
    }
    if dialect.is_posix() && b == b'$' {
        let end = scan_posix_dollar(bytes, i);
        if end > i + 1 {
            expansions.push((i, end));
            return (end, false);
        }
    }
    if dialect.is_posix() && b == b'{' {
        if let Some(end) = scan_brace_expansion(bytes, i) {
            expansions.push((i, end));
            return (end, false);
        }
    }
    if dialect == ShellDialect::Cmd && b == b'%' {
        if let Some(end) = scan_cmd_percent_var(bytes, i) {
            expansions.push((i, end));
            return (end, false);
        }
    }
    (i + 1, false)
}

fn is_word_terminator(bytes: &[u8], i: usize, dialect: ShellDialect) -> bool {
    let b = bytes[i];
    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'|' | b'&' | b'>' | b'<') {
        return true;
    }
    if b == b';' && dialect != ShellDialect::Cmd {
        return true;
    }
    dialect.is_posix() && matches!(b, b'(' | b')')
}

fn scan_single_quote(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            return (i + 1, true);
        }
        i += 1;
    }
    (bytes.len(), false)
}

fn scan_double_quote(
    bytes: &[u8],
    start: usize,
    dialect: ShellDialect,
) -> (usize, bool, Vec<(usize, usize)>) {
    let len = bytes.len();
    let mut i = start + 1;
    let mut expansions = Vec::new();
    while i < len {
        let b = bytes[i];
        if b == b'"' {
            return (i + 1, true, expansions);
        }
        if (dialect.is_posix() && b == b'\\') || (dialect == ShellDialect::PowerShell && b == b'`')
        {
            i = (i + 2).min(len);
            continue;
        }
        if (dialect.is_posix() || dialect == ShellDialect::PowerShell)
            && b == b'$'
            && bytes.get(i + 1) == Some(&b'(')
        {
            let end = scan_balanced_parens(bytes, i + 1, dialect);
            expansions.push((i, end));
            i = end;
            continue;
        }
        if dialect.is_posix() && b == b'`' {
            let (end, _) = scan_backticks(bytes, i);
            expansions.push((i, end));
            i = end;
            continue;
        }
        if dialect.is_posix() && b == b'$' {
            let end = scan_posix_dollar(bytes, i);
            if end > i + 1 {
                expansions.push((i, end));
                i = end;
                continue;
            }
        }
        if dialect == ShellDialect::Cmd && b == b'%' {
            if let Some(end) = scan_cmd_percent_var(bytes, i) {
                expansions.push((i, end));
                i = end;
                continue;
            }
        }
        i += 1;
    }
    (len, false, expansions)
}

fn scan_backticks(bytes: &[u8], start: usize) -> (usize, bool) {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == b'\\' {
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'`' {
            return (i + 1, true);
        }
        i += 1;
    }
    (len, false)
}

fn scan_balanced_parens(bytes: &[u8], open_paren: usize, dialect: ShellDialect) -> usize {
    let len = bytes.len();
    let mut i = open_paren + 1;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        let b = bytes[i];
        if b == b'\\' && dialect.is_posix() {
            i = (i + 2).min(len);
            continue;
        }
        if b == b'\'' && dialect != ShellDialect::Cmd {
            let (end, _) = scan_single_quote(bytes, i);
            i = end;
            continue;
        }
        if b == b'"' {
            let (end, _, _) = scan_double_quote(bytes, i, dialect);
            i = end;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
        }
        i += 1;
    }
    i
}

fn scan_posix_dollar(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let Some(&next) = bytes.get(start + 1) else {
        return start + 1;
    };
    if next == b'{' {
        let mut i = start + 2;
        let mut depth = 1usize;
        while i < len && depth > 0 {
            if bytes[i] == b'{' {
                depth += 1;
            } else if bytes[i] == b'}' {
                depth -= 1;
            }
            i += 1;
        }
        return i;
    }
    if next.is_ascii_alphabetic() || next == b'_' {
        let mut i = start + 2;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        return i;
    }
    start + 1
}

fn scan_brace_expansion(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut saw_comma = false;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            return None;
        }
        if b == b',' {
            saw_comma = true;
        } else if b == b'}' {
            return if saw_comma { Some(i + 1) } else { None };
        }
        i += 1;
    }
    None
}

fn scan_cmd_percent_var(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut has_ident = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            return if has_ident { Some(i + 1) } else { None };
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            has_ident = true;
            i += 1;
        } else {
            return None;
        }
    }
    None
}
