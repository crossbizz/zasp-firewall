//! Zero-panic JavaScript expression lexer and token-boundary detector for MongoDB
//! `$where`, `$function`, and `$accumulator` string payloads.

use crate::input::InputSet;
use crate::matcher::find_input_matches;
use crate::verdict::InputMatchRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsTokenKind {
    StringLiteral,
    UnclosedString,
    Comment,
    UnclosedComment,
    Identifier,
    Number,
    Operator,
    Punctuation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JsToken {
    kind: JsTokenKind,
    start: usize,
    end: usize,
}

impl JsToken {
    fn text<'a>(&self, src: &'a str) -> &'a str {
        src.get(self.start..self.end).unwrap_or("")
    }
}

/// Detect user-controlled JS code or quote/token breakouts inside a MongoDB JS expression.
pub(crate) fn detect_js_injection(inputs: &InputSet, expr: &str) -> Option<InputMatchRef> {
    if inputs.is_empty() || expr.is_empty() {
        return None;
    }

    let trimmed_expr = expr.trim();
    if trimmed_expr.is_empty() {
        return None;
    }

    // 1. Entire `$where` / `$function` expression supplied directly by user input.
    for entry in inputs.entries() {
        let raw = entry.value.trim();
        if !raw.is_empty() && raw.eq_ignore_ascii_case(trimmed_expr) {
            return Some(InputMatchRef {
                source: entry.source,
                path: entry.path.clone(),
            });
        }
    }

    // 2. User input interpolated into a JS expression: apply token-boundary analysis.
    let matches = find_input_matches(inputs, expr);
    if matches.is_empty() {
        return None;
    }

    let tokens = tokenize_js(expr);
    if tokens.is_empty() {
        return None;
    }

    for matched in matches {
        if is_js_injection_span(&tokens, expr, matched.start, matched.end) {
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

fn is_js_injection_span(tokens: &[JsToken], src: &str, start: usize, end: usize) -> bool {
    let (span_start, span_end) = trim_ws_span(src, start, end);
    if span_start >= span_end {
        return false;
    }

    let Some((first_idx, last_idx)) = overlapping_tokens(tokens, span_start, span_end) else {
        return false;
    };
    let slice = &tokens[first_idx..=last_idx];

    if slice.len() == 1 {
        let tok = slice[0];
        return match tok.kind {
            JsTokenKind::StringLiteral => false,
            JsTokenKind::UnclosedString | JsTokenKind::UnclosedComment => true,
            JsTokenKind::Comment => span_start <= tok.start,
            JsTokenKind::Identifier | JsTokenKind::Number => false,
            JsTokenKind::Operator | JsTokenKind::Punctuation => {
                matches!(tok.text(src), ";" | "||" | "&&")
            }
        };
    }

    // Multi-token span: check string literal breakout, comments, semicolons, or JS syntax.
    let first = slice[0];
    let last = slice[slice.len() - 1];
    if first.kind == JsTokenKind::StringLiteral && span_start > first.start {
        return true;
    }
    if last.kind == JsTokenKind::StringLiteral && span_end < last.end {
        return true;
    }
    if slice.iter().any(|t| {
        matches!(
            t.kind,
            JsTokenKind::UnclosedString | JsTokenKind::UnclosedComment
        )
    }) {
        return true;
    }
    if slice
        .iter()
        .any(|t| t.kind == JsTokenKind::Comment && span_start <= t.start)
    {
        return true;
    }

    // Check if the user-controlled multi-token span introduces JS operators/control/calls.
    slice.iter().any(|tok| match tok.kind {
        JsTokenKind::Operator => matches!(
            tok.text(src),
            "||" | "&&" | "==" | "===" | "!=" | "!==" | "=>" | "=" | ">" | "<" | ">=" | "<="
        ),
        JsTokenKind::Punctuation => matches!(tok.text(src), ";" | "(" | ")" | "{" | "}"),
        JsTokenKind::Identifier => matches!(
            tok.text(src),
            "return" | "function" | "while" | "for" | "sleep" | "this" | "true" | "false" | "var"
        ),
        _ => false,
    })
}

fn trim_ws_span(src: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    let bytes = src.as_bytes();
    while start < end && bytes.get(start).is_some_and(u8::is_ascii_whitespace) {
        start += 1;
    }
    while end > start && bytes.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
        end -= 1;
    }
    (start, end)
}

fn overlapping_tokens(
    tokens: &[JsToken],
    span_start: usize,
    span_end: usize,
) -> Option<(usize, usize)> {
    let start_idx = tokens.partition_point(|t| t.end <= span_start);
    let mut first: Option<usize> = None;
    let mut last: Option<usize> = None;
    for (offset, tok) in tokens[start_idx..].iter().enumerate() {
        if tok.start >= span_end {
            break;
        }
        let idx = start_idx + offset;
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

fn tokenize_js(src: &str) -> Vec<JsToken> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let (kind, next) = scan_string(bytes, i, b);
            out.push(JsToken {
                kind,
                start: i,
                end: next,
            });
            i = next;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(JsToken {
                kind: JsTokenKind::Comment,
                start,
                end: i,
            });
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = len;
            }
            out.push(JsToken {
                kind: if closed {
                    JsTokenKind::Comment
                } else {
                    JsTokenKind::UnclosedComment
                },
                start,
                end: i,
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            out.push(JsToken {
                kind: JsTokenKind::Identifier,
                start,
                end: i,
            });
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            out.push(JsToken {
                kind: JsTokenKind::Number,
                start,
                end: i,
            });
            continue;
        }
        if let Some(op_len) = match_js_operator(bytes, i) {
            out.push(JsToken {
                kind: JsTokenKind::Operator,
                start: i,
                end: i + op_len,
            });
            i += op_len;
            continue;
        }
        let next = next_char_boundary(src, i);
        out.push(JsToken {
            kind: JsTokenKind::Punctuation,
            start: i,
            end: next,
        });
        i = next;
    }

    out
}

fn scan_string(bytes: &[u8], start: usize, quote: u8) -> (JsTokenKind, usize) {
    let mut i = start + 1;
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'\\' {
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == quote {
            return (JsTokenKind::StringLiteral, i + 1);
        }
        i += 1;
    }
    (JsTokenKind::UnclosedString, len)
}

fn match_js_operator(bytes: &[u8], i: usize) -> Option<usize> {
    let rem = bytes.get(i..)?;
    if rem.starts_with(b"===") || rem.starts_with(b"!==") {
        return Some(3);
    }
    for two in [b"||", b"&&", b"==", b"!=", b"<=", b">=", b"=>"] {
        if rem.starts_with(two) {
            return Some(2);
        }
    }
    if matches!(
        rem.first().copied(),
        Some(b'=' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'!' | b'&' | b'|')
    ) {
        return Some(1);
    }
    None
}

fn next_char_boundary(src: &str, i: usize) -> usize {
    let mut next = i + 1;
    while next < src.len() && !src.is_char_boundary(next) {
        next += 1;
    }
    next.min(src.len())
}
