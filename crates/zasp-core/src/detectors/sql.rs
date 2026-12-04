//! Token-boundary SQL injection detector (Postgres, MySQL, SQLite).
//!
//! Acts ONLY when a captured user input appears inside the SQL query and either:
//! 1. breaks out of a string literal or quoted identifier,
//! 2. introduces an unclosed quote/comment, statement terminator (`;`), or SQL comment, or
//! 3. injects multi-token SQL structure (operators, clauses, functions, subqueries, UNION)
//!    outside of a single scalar literal/identifier or static parameterized placeholder skeleton.

use super::sql_guards::{
    introduces_sql_structure, is_benign_signed_number, is_pure_placeholder_query,
    is_static_template_coincidence,
};
use crate::input::InputSet;
use crate::matcher::{find_input_matches, InputMatch};
use crate::sql_lexer::{tokenize, SqlDialect, SqlToken, SqlTokenKind};
use crate::verdict::InputMatchRef;

/// Rule identifier for SQL injection.
pub const RULE_SQL_INJECTION: &str = "sql_injection";

/// Analyze a SQL query against `inputs` for `dialect`, returning the offending input source.
pub fn detect_sql_injection(
    inputs: &InputSet,
    dialect: Option<&str>,
    payload: &str,
) -> Option<InputMatchRef> {
    let matches = find_input_matches(inputs, payload);
    if matches.is_empty() {
        return None;
    }

    let tokens = tokenize(payload, SqlDialect::parse(dialect));
    if tokens.is_empty() || is_pure_placeholder_query(&tokens, payload) {
        return None;
    }

    for matched in matches {
        if is_injection_match(&tokens, payload, matched) {
            if let Some(entry) = inputs.entries().get(matched.entry_index) {
                return Some(InputMatchRef {
                    source: entry.source,
                    path: entry.path.clone(),
                });
            }
        }
    }

    None
}

fn is_injection_match(tokens: &[SqlToken], payload: &str, matched: InputMatch) -> bool {
    let (span_start, span_end) = trim_ascii_whitespace_span(payload, matched.start, matched.end);
    if span_start >= span_end {
        return false;
    }

    let Some((first_idx, last_idx)) = overlapping_token_range(tokens, span_start, span_end) else {
        return false;
    };
    let slice = &tokens[first_idx..=last_idx];

    if slice.len() == 1 {
        return evaluate_single_token(slice[0], payload, span_start, span_end);
    }

    evaluate_multi_token(tokens, first_idx, last_idx, payload, span_start, span_end)
}

fn trim_ascii_whitespace_span(payload: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    let bytes = payload.as_bytes();
    while start < end && bytes.get(start).is_some_and(u8::is_ascii_whitespace) {
        start += 1;
    }
    while end > start && bytes.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
        end -= 1;
    }
    (start, end)
}

fn overlapping_token_range(
    tokens: &[SqlToken],
    span_start: usize,
    span_end: usize,
) -> Option<(usize, usize)> {
    let mut first: Option<usize> = None;
    let mut last: Option<usize> = None;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.end <= span_start {
            continue;
        }
        if tok.start >= span_end {
            break;
        }
        if first.is_none() {
            first = Some(idx);
        }
        last = Some(idx);
    }
    match (first, last) {
        (Some(f), Some(l)) => Some((f, l)),
        _ => None,
    }
}

fn evaluate_single_token(tok: SqlToken, payload: &str, span_start: usize, span_end: usize) -> bool {
    match tok.kind {
        SqlTokenKind::StringLiteral | SqlTokenKind::QuotedIdentifier => {
            let _ = span_start >= tok.interior_start() && span_end <= tok.interior_end();
            false
        }
        SqlTokenKind::UnclosedQuote | SqlTokenKind::UnclosedComment => {
            let text = payload.get(span_start..span_end).unwrap_or("");
            text.contains('\'')
                || text.contains('"')
                || text.contains('`')
                || text.contains('$')
                || text.contains("/*")
        }
        SqlTokenKind::Comment => span_start <= tok.start,
        SqlTokenKind::Semicolon => true,
        SqlTokenKind::Number
        | SqlTokenKind::Word
        | SqlTokenKind::Placeholder
        | SqlTokenKind::Operator
        | SqlTokenKind::LParen
        | SqlTokenKind::RParen
        | SqlTokenKind::Comma => false,
    }
}

fn evaluate_multi_token(
    tokens: &[SqlToken],
    first_idx: usize,
    last_idx: usize,
    payload: &str,
    span_start: usize,
    span_end: usize,
) -> bool {
    let slice = &tokens[first_idx..=last_idx];
    let first_tok = slice[0];
    let last_tok = slice[slice.len() - 1];

    if has_quote_breakout(slice, span_start, span_end) {
        return true;
    }
    if slice.iter().any(|t| {
        matches!(
            t.kind,
            SqlTokenKind::Semicolon | SqlTokenKind::UnclosedQuote | SqlTokenKind::UnclosedComment
        )
    }) {
        return true;
    }
    if slice
        .iter()
        .any(|t| t.kind == SqlTokenKind::Comment && span_start <= t.start)
    {
        return true;
    }
    if has_set_op_or_subquery(slice, payload) {
        return true;
    }

    if is_benign_signed_number(tokens, first_idx, slice, payload, span_start, span_end) {
        return false;
    }

    if is_static_template_coincidence(tokens, first_idx, last_idx, payload) {
        return false;
    }

    if (first_tok.kind == SqlTokenKind::Word && span_start > first_tok.start)
        || (last_tok.kind == SqlTokenKind::Word && span_end < last_tok.end)
    {
        return false;
    }

    introduces_sql_structure(slice, payload)
}

fn has_quote_breakout(slice: &[SqlToken], span_start: usize, span_end: usize) -> bool {
    let first = slice[0];
    let last = slice[slice.len() - 1];

    if matches!(
        first.kind,
        SqlTokenKind::StringLiteral | SqlTokenKind::QuotedIdentifier
    ) && span_start > first.start
    {
        return true;
    }
    if matches!(
        last.kind,
        SqlTokenKind::StringLiteral | SqlTokenKind::QuotedIdentifier
    ) && span_end < last.end
    {
        return true;
    }
    false
}

fn has_set_op_or_subquery(slice: &[SqlToken], payload: &str) -> bool {
    let mut saw_lparen = false;
    for tok in slice {
        if tok.kind == SqlTokenKind::LParen {
            saw_lparen = true;
            continue;
        }
        if tok.kind == SqlTokenKind::Word {
            let word = tok.text(payload);
            if word.eq_ignore_ascii_case("UNION")
                || word.eq_ignore_ascii_case("INTERSECT")
                || word.eq_ignore_ascii_case("EXCEPT")
                || word.eq_ignore_ascii_case("ATTACH")
                || word.eq_ignore_ascii_case("WAITFOR")
                || word.eq_ignore_ascii_case("OUTFILE")
                || word.eq_ignore_ascii_case("DUMPFILE")
            {
                return true;
            }
            if saw_lparen && word.eq_ignore_ascii_case("SELECT") {
                return true;
            }
        }
    }
    false
}
