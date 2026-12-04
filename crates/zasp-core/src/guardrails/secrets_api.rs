//! Linear-time detector for `secret.generic_api_key` (provider prefixes, Bearer JWTs, high-entropy assignments).

use crate::event::{EventCategory, Severity};
use crate::guardrails::secrets::{
    char_class_count, extract_assigned_value, is_ident_byte, is_placeholder_token, shannon_entropy,
};
use crate::guardrails::{GuardrailMatch, RULE_SECRET_GENERIC_API_KEY};

fn is_prefixed_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

pub(crate) fn scan_generic_api_keys(text: &str, lower: &str, out: &mut Vec<GuardrailMatch>) {
    scan_prefixed_tokens(text, out);
    scan_bearer_tokens(text, lower, out);
    scan_contextual_assignments(text, lower, out);
}

fn scan_prefixed_tokens(text: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if !matches!(
            b,
            b's' | b'r' | b'g' | b'x' | b'A' | b'h' | b'n' | b'p' | b'S' | b'z'
        ) {
            i += 1;
            continue;
        }
        let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        if !left_ok {
            i += 1;
            continue;
        }

        if let Some(end) = match_known_token_prefix(bytes, i) {
            let token_bytes = bytes.get(i..end).unwrap_or(b"");
            let token_str = text.get(i..end).unwrap_or("");
            if !is_placeholder_token(token_str) && shannon_entropy(token_bytes) >= 3.0 {
                out.push(GuardrailMatch {
                    rule_id: RULE_SECRET_GENERIC_API_KEY,
                    category: EventCategory::SensitiveData,
                    severity: Severity::High,
                    start: i,
                    end,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn consume_prefixed_token(bytes: &[u8], start: usize, allow_dot: bool) -> usize {
    let mut j = start;
    while j < bytes.len() {
        let b = bytes[j];
        if is_prefixed_token_byte(b) || (allow_dot && b == b'.') {
            j += 1;
        } else {
            break;
        }
    }
    while j > start && bytes[j - 1] == b'.' {
        j -= 1;
    }
    j
}

fn match_known_token_prefix(bytes: &[u8], start: usize) -> Option<usize> {
    let rem = bytes.get(start..)?;
    if rem.len() < 3 {
        return None;
    }
    match rem[0] {
        b's' => {
            if rem.starts_with(b"sk-") {
                let end = consume_prefixed_token(bytes, start, false);
                let suffix = bytes.get(start + 3..end)?;
                return (suffix.len() >= 20 && char_class_count(suffix) >= 2).then_some(end);
            }
            if rem.starts_with(b"sk_live_") || rem.starts_with(b"sk_test_") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 8) >= 20).then_some(end);
            }
            None
        }
        b'r' => {
            if rem.starts_with(b"rk_live_") || rem.starts_with(b"rk_test_") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 8) >= 20).then_some(end);
            }
            None
        }
        b'g' => {
            for p in [
                b"github_pat_".as_slice(),
                b"ghp_".as_slice(),
                b"gho_".as_slice(),
                b"ghu_".as_slice(),
                b"ghs_".as_slice(),
                b"ghr_".as_slice(),
            ] {
                if rem.starts_with(p) {
                    let end = consume_prefixed_token(bytes, start, false);
                    return (end - (start + p.len()) >= 24).then_some(end);
                }
            }
            if rem.starts_with(b"glpat-") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 6) >= 18).then_some(end);
            }
            None
        }
        b'x' => {
            if rem.len() >= 5
                && rem.starts_with(b"xox")
                && matches!(rem[3], b'b' | b'a' | b'p' | b'r' | b's')
                && rem[4] == b'-'
            {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 5) >= 16).then_some(end);
            }
            None
        }
        b'A' => {
            if rem.starts_with(b"AIza") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - start == 39).then_some(end);
            }
            None
        }
        b'h' => {
            if rem.starts_with(b"hf_") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 3) >= 24).then_some(end);
            }
            None
        }
        b'n' => {
            if rem.starts_with(b"npm_") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 4) >= 24).then_some(end);
            }
            None
        }
        b'p' => {
            if rem.starts_with(b"pypi-") {
                let end = consume_prefixed_token(bytes, start, false);
                return (end - (start + 5) >= 24).then_some(end);
            }
            None
        }
        b'S' => {
            if rem.starts_with(b"SG.") {
                let end = consume_prefixed_token(bytes, start, true);
                let body = bytes.get(start + 3..end)?;
                if let Some(dot_pos) = body.iter().position(|&b| b == b'.') {
                    if dot_pos >= 16 && body.len().saturating_sub(dot_pos + 1) >= 16 {
                        return Some(end);
                    }
                }
            }
            None
        }
        b'z' => {
            for p in [
                b"zasp_sensor_v".as_slice(),
                b"zasp_live_".as_slice(),
                b"zasp_test_".as_slice(),
            ] {
                if rem.starts_with(p) {
                    let end = consume_prefixed_token(bytes, start, true);
                    return (end - start >= 20).then_some(end);
                }
            }
            None
        }
        _ => None,
    }
}

fn scan_bearer_tokens(text: &str, lower: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let mut cursor = 0usize;

    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find("bearer ")) {
        let pos = cursor + rel;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let mut tok_start = pos + "bearer ".len();
        while tok_start < bytes.len() && bytes[tok_start] == b' ' {
            tok_start += 1;
        }
        if left_ok && tok_start < bytes.len() {
            let tok_end = consume_prefixed_token(bytes, tok_start, true);
            let tok_bytes = bytes.get(tok_start..tok_end).unwrap_or(b"");
            let tok_str = text.get(tok_start..tok_end).unwrap_or("");
            if tok_bytes.len() >= 24
                && !is_placeholder_token(tok_str)
                && char_class_count(tok_bytes) >= 2
                && shannon_entropy(tok_bytes) >= 3.4
            {
                out.push(GuardrailMatch {
                    rule_id: RULE_SECRET_GENERIC_API_KEY,
                    category: EventCategory::SensitiveData,
                    severity: Severity::High,
                    start: tok_start,
                    end: tok_end,
                });
            }
            cursor = tok_end.max(tok_start + 1);
        } else {
            cursor = tok_start.max(pos + 7);
        }
    }
}

fn scan_contextual_assignments(text: &str, lower: &str, out: &mut Vec<GuardrailMatch>) {
    let has_key = lower.contains("key");
    let has_token = lower.contains("token");
    let has_secret = lower.contains("secret");
    if !has_key && !has_token && !has_secret {
        return;
    }

    const KEYS: [(&str, u8); 9] = [
        ("api_key", 0),
        ("apikey", 0),
        ("api-key", 0),
        ("secret_key", 0),
        ("x-api-key", 0),
        ("access_token", 1),
        ("auth_token", 1),
        ("private_token", 1),
        ("client_secret", 2),
    ];
    let bytes = text.as_bytes();

    for (key, group) in KEYS {
        if (group == 0 && !has_key) || (group == 1 && !has_token) || (group == 2 && !has_secret) {
            continue;
        }
        let mut cursor = 0usize;
        while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(key)) {
            let pos = cursor + rel;
            let key_end = pos + key.len();
            let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let right_ok = key_end == bytes.len() || !is_ident_byte(bytes[key_end]);
            if left_ok && right_ok {
                if let Some((val_start, val_end)) = extract_assigned_value(bytes, key_end) {
                    let val_bytes = bytes.get(val_start..val_end).unwrap_or(b"");
                    let val_str = text.get(val_start..val_end).unwrap_or("");
                    if val_bytes.len() >= 20
                        && !is_placeholder_token(val_str)
                        && char_class_count(val_bytes) >= 2
                        && shannon_entropy(val_bytes) >= 3.4
                    {
                        out.push(GuardrailMatch {
                            rule_id: RULE_SECRET_GENERIC_API_KEY,
                            category: EventCategory::SensitiveData,
                            severity: Severity::High,
                            start: val_start,
                            end: val_end,
                        });
                    }
                }
            }
            cursor = key_end;
        }
    }
}
