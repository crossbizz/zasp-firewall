//! Benign-invariant guards and structural predicates for SQL injection detection.

use crate::sql_lexer::{SqlToken, SqlTokenKind};

/// Allow unary signed numeric literals (e.g. `-42`, `+10`) while still blocking `1-1`.
pub(super) fn is_benign_signed_number(
    tokens: &[SqlToken],
    first_idx: usize,
    slice: &[SqlToken],
    payload: &str,
    span_start: usize,
    span_end: usize,
) -> bool {
    if slice.len() != 2 {
        return false;
    }
    let sign = slice[0];
    let num = slice[1];
    if sign.kind != SqlTokenKind::Operator || num.kind != SqlTokenKind::Number {
        return false;
    }
    let sign_text = sign.text(payload);
    if sign_text != "-" && sign_text != "+" {
        return false;
    }
    if span_start != sign.start || span_end != num.end {
        return false;
    }
    if first_idx == 0 {
        return true;
    }
    let prev = tokens[first_idx - 1];
    let prev_is_value_token = matches!(
        prev.kind,
        SqlTokenKind::Number
            | SqlTokenKind::StringLiteral
            | SqlTokenKind::QuotedIdentifier
            | SqlTokenKind::Placeholder
            | SqlTokenKind::RParen
    );
    let prev_is_ident =
        prev.kind == SqlTokenKind::Word && !is_clause_or_op_keyword(prev.text(payload));
    !prev_is_value_token && !prev_is_ident
}

/// Guard against coincidental matches against static parameterized query templates.
pub(super) fn is_static_template_coincidence(
    tokens: &[SqlToken],
    first_idx: usize,
    last_idx: usize,
    payload: &str,
) -> bool {
    let slice = &tokens[first_idx..=last_idx];

    if slice.iter().any(|t| t.kind == SqlTokenKind::Placeholder) {
        return true;
    }
    if first_idx == 0 {
        return true;
    }

    if let Some(next_tok) = tokens.get(last_idx + 1) {
        if next_tok.kind == SqlTokenKind::Placeholder {
            return true;
        }
        if next_tok.kind == SqlTokenKind::Operator
            && tokens
                .get(last_idx + 2)
                .is_some_and(|t| t.kind == SqlTokenKind::Placeholder)
        {
            return true;
        }
    }

    let first_word = slice[0].text(payload);
    if first_idx == 1 && tokens[0].text(payload).eq_ignore_ascii_case("SELECT") && first_word == "*"
    {
        return true;
    }
    if first_word.eq_ignore_ascii_case("FROM") && slice.iter().all(|t| t.kind == SqlTokenKind::Word)
    {
        return true;
    }

    let has_placeholder = tokens.iter().any(|t| t.kind == SqlTokenKind::Placeholder);
    if has_placeholder && is_static_pagination_clause(tokens, last_idx, slice, payload) {
        return true;
    }
    if has_placeholder && is_static_escape_clause(tokens, first_idx, slice, payload) {
        return true;
    }

    false
}

/// Allow coincidental matches against a trailing static `LIMIT`/`OFFSET` clause
/// inside a parameterized query (e.g., ORM pagination `... WHERE col LIKE ? LIMIT 10`).
fn is_static_pagination_clause(
    tokens: &[SqlToken],
    last_idx: usize,
    slice: &[SqlToken],
    payload: &str,
) -> bool {
    let tail = &tokens[last_idx + 1..];
    let tail_is_empty = tail.is_empty();
    let tail_is_offset = tail.len() == 2
        && tail[0].kind == SqlTokenKind::Word
        && tail[0].text(payload).eq_ignore_ascii_case("OFFSET")
        && tail[1].kind == SqlTokenKind::Number;

    match slice.len() {
        2 => {
            let kw = slice[0];
            let num = slice[1];
            if kw.kind != SqlTokenKind::Word || num.kind != SqlTokenKind::Number {
                return false;
            }
            if kw.text(payload).eq_ignore_ascii_case("LIMIT") {
                tail_is_empty || tail_is_offset
            } else if kw.text(payload).eq_ignore_ascii_case("OFFSET") {
                tail_is_empty
            } else {
                false
            }
        }
        4 => {
            if !tail_is_empty {
                return false;
            }
            let is_limit_offset = slice[0].kind == SqlTokenKind::Word
                && slice[0].text(payload).eq_ignore_ascii_case("LIMIT")
                && slice[1].kind == SqlTokenKind::Number
                && slice[2].kind == SqlTokenKind::Word
                && slice[2].text(payload).eq_ignore_ascii_case("OFFSET")
                && slice[3].kind == SqlTokenKind::Number;
            let is_mysql_limit = slice[0].kind == SqlTokenKind::Word
                && slice[0].text(payload).eq_ignore_ascii_case("LIMIT")
                && slice[1].kind == SqlTokenKind::Number
                && slice[2].kind == SqlTokenKind::Comma
                && slice[3].kind == SqlTokenKind::Number;
            is_limit_offset || is_mysql_limit
        }
        _ => false,
    }
}

/// Allow coincidental matches against an ORM static `LIKE ? ESCAPE '\'` clause
/// immediately following a bound placeholder.
fn is_static_escape_clause(
    tokens: &[SqlToken],
    first_idx: usize,
    slice: &[SqlToken],
    payload: &str,
) -> bool {
    first_idx > 0
        && tokens[first_idx - 1].kind == SqlTokenKind::Placeholder
        && slice.len() == 2
        && slice[0].kind == SqlTokenKind::Word
        && slice[0].text(payload).eq_ignore_ascii_case("ESCAPE")
        && slice[1].kind == SqlTokenKind::StringLiteral
}

/// Return true if a multi-token matched span introduces SQL operators, clauses, or literals.
pub(super) fn introduces_sql_structure(slice: &[SqlToken], payload: &str) -> bool {
    for tok in slice {
        match tok.kind {
            SqlTokenKind::Operator
            | SqlTokenKind::LParen
            | SqlTokenKind::RParen
            | SqlTokenKind::Comma
            | SqlTokenKind::Semicolon
            | SqlTokenKind::Comment
            | SqlTokenKind::UnclosedComment
            | SqlTokenKind::UnclosedQuote
            | SqlTokenKind::Number
            | SqlTokenKind::StringLiteral
            | SqlTokenKind::QuotedIdentifier => return true,
            SqlTokenKind::Word if is_injection_keyword(tok.text(payload)) => return true,
            SqlTokenKind::Word | SqlTokenKind::Placeholder => {}
        }
    }
    false
}

/// Return true only when the entire query is a single parameterized statement whose dynamic
/// value positions are all placeholders (`$1`, `?`, `%s`, `:name`) with no literals, comments,
/// semicolons, subqueries, set operations, or function calls.
pub(super) fn is_pure_placeholder_query(tokens: &[SqlToken], payload: &str) -> bool {
    let mut has_placeholder = false;

    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            SqlTokenKind::Placeholder => {
                has_placeholder = true;
            }
            SqlTokenKind::StringLiteral
            | SqlTokenKind::QuotedIdentifier
            | SqlTokenKind::UnclosedQuote
            | SqlTokenKind::Number
            | SqlTokenKind::Semicolon
            | SqlTokenKind::Comment
            | SqlTokenKind::UnclosedComment => return false,
            SqlTokenKind::Word => {
                let w = tok.text(payload);
                if idx > 0 && w.eq_ignore_ascii_case("SELECT") {
                    return false;
                }
                if is_disallowed_in_placeholder_query(w) {
                    return false;
                }
                if tokens
                    .get(idx + 1)
                    .is_some_and(|next| next.kind == SqlTokenKind::LParen)
                {
                    let is_values_or_in =
                        w.eq_ignore_ascii_case("VALUES") || w.eq_ignore_ascii_case("IN");
                    let is_insert_table = idx >= 2
                        && tokens[idx - 1].text(payload).eq_ignore_ascii_case("INTO")
                        && tokens[idx - 2].text(payload).eq_ignore_ascii_case("INSERT");
                    if !is_values_or_in && !is_insert_table {
                        return false;
                    }
                }
                if (w.eq_ignore_ascii_case("OR") || w.eq_ignore_ascii_case("AND"))
                    && !next_predicate_uses_placeholder(tokens, idx + 1)
                {
                    return false;
                }
            }
            SqlTokenKind::Operator => {
                let op = tok.text(payload);
                if matches!(op, "=" | "!=" | "<>" | "<" | ">" | "<=" | ">=")
                    && !tokens
                        .get(idx + 1)
                        .is_some_and(|next| next.kind == SqlTokenKind::Placeholder)
                {
                    return false;
                }
            }
            SqlTokenKind::LParen | SqlTokenKind::RParen | SqlTokenKind::Comma => {}
        }
    }

    has_placeholder
}

fn next_predicate_uses_placeholder(tokens: &[SqlToken], start: usize) -> bool {
    let end = (start + 6).min(tokens.len());
    tokens[start..end]
        .iter()
        .any(|t| t.kind == SqlTokenKind::Placeholder)
}

fn is_disallowed_in_placeholder_query(w: &str) -> bool {
    w.eq_ignore_ascii_case("UNION")
        || w.eq_ignore_ascii_case("INTERSECT")
        || w.eq_ignore_ascii_case("EXCEPT")
        || w.eq_ignore_ascii_case("DROP")
        || w.eq_ignore_ascii_case("TRUNCATE")
        || w.eq_ignore_ascii_case("ALTER")
        || w.eq_ignore_ascii_case("EXEC")
        || w.eq_ignore_ascii_case("EXECUTE")
        || w.eq_ignore_ascii_case("ATTACH")
        || w.eq_ignore_ascii_case("PRAGMA")
        || w.eq_ignore_ascii_case("WAITFOR")
        || w.eq_ignore_ascii_case("OUTFILE")
        || w.eq_ignore_ascii_case("DUMPFILE")
        || w.eq_ignore_ascii_case("CASE")
        || w.eq_ignore_ascii_case("TRUE")
        || w.eq_ignore_ascii_case("FALSE")
}

fn is_clause_or_op_keyword(word: &str) -> bool {
    word.eq_ignore_ascii_case("WHERE")
        || word.eq_ignore_ascii_case("AND")
        || word.eq_ignore_ascii_case("OR")
        || word.eq_ignore_ascii_case("NOT")
        || word.eq_ignore_ascii_case("SET")
        || word.eq_ignore_ascii_case("VALUES")
        || word.eq_ignore_ascii_case("LIMIT")
        || word.eq_ignore_ascii_case("OFFSET")
        || word.eq_ignore_ascii_case("HAVING")
        || word.eq_ignore_ascii_case("BY")
        || word.eq_ignore_ascii_case("IN")
        || word.eq_ignore_ascii_case("LIKE")
        || word.eq_ignore_ascii_case("IS")
        || word.eq_ignore_ascii_case("CASE")
        || word.eq_ignore_ascii_case("WHEN")
        || word.eq_ignore_ascii_case("THEN")
        || word.eq_ignore_ascii_case("ELSE")
        || word.eq_ignore_ascii_case("SELECT")
        || word.eq_ignore_ascii_case("RETURN")
}

fn is_injection_keyword(word: &str) -> bool {
    word.eq_ignore_ascii_case("OR")
        || word.eq_ignore_ascii_case("AND")
        || word.eq_ignore_ascii_case("UNION")
        || word.eq_ignore_ascii_case("SELECT")
        || word.eq_ignore_ascii_case("DROP")
        || word.eq_ignore_ascii_case("DELETE")
        || word.eq_ignore_ascii_case("INSERT")
        || word.eq_ignore_ascii_case("UPDATE")
        || word.eq_ignore_ascii_case("HAVING")
        || word.eq_ignore_ascii_case("OFFSET")
        || word.eq_ignore_ascii_case("LIMIT")
        || word.eq_ignore_ascii_case("INTO")
        || word.eq_ignore_ascii_case("CASE")
        || word.eq_ignore_ascii_case("WHEN")
        || word.eq_ignore_ascii_case("THEN")
        || word.eq_ignore_ascii_case("EXEC")
        || word.eq_ignore_ascii_case("EXECUTE")
        || word.eq_ignore_ascii_case("WAITFOR")
        || word.eq_ignore_ascii_case("SLEEP")
        || word.eq_ignore_ascii_case("BENCHMARK")
        || word.eq_ignore_ascii_case("ATTACH")
        || word.eq_ignore_ascii_case("PRAGMA")
}
