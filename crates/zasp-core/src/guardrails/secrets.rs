//! Linear-time secret detectors: `secret.private_key`, `secret.aws_access_key`, and shared entropy helpers.

use crate::event::{EventCategory, Severity};
use crate::guardrails::{GuardrailMatch, RULE_SECRET_AWS_ACCESS_KEY, RULE_SECRET_PRIVATE_KEY};

/// Scan `text` for all 3 canonical secret rules.
pub fn scan_secrets(text: &str, out: &mut Vec<GuardrailMatch>) {
    let lower = text.to_ascii_lowercase();
    scan_secrets_with_lower(text, &lower, out);
}

pub(crate) fn scan_secrets_with_lower(text: &str, lower: &str, out: &mut Vec<GuardrailMatch>) {
    scan_private_keys(text, out);
    scan_aws_keys(text, lower, out);
    crate::guardrails::secrets_api::scan_generic_api_keys(text, lower, out);
}

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

/// Compute Shannon entropy (bits per byte) of an ASCII token slice.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub(crate) fn char_class_count(bytes: &[u8]) -> u8 {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_sym = false;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_sym = true;
        }
    }
    u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit) + u8::from(has_sym)
}

pub(crate) fn is_placeholder_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains("your_")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.contains("replace_me")
        || lower.contains("example_key")
        || lower.contains("dummy_key")
        || lower.contains("insert_key")
        || lower.contains("redacted")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
}

pub(crate) fn extract_assigned_value(bytes: &[u8], after_key: usize) -> Option<(usize, usize)> {
    let n = bytes.len();
    let mut j = after_key;
    if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
        j += 1;
    }
    while j < n && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= n || (bytes[j] != b'=' && bytes[j] != b':') {
        return None;
    }
    j += 1;
    while j < n && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    let quote = if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
        let q = bytes[j];
        j += 1;
        Some(q)
    } else {
        None
    };

    let val_start = j;
    while j < n && is_token_byte(bytes[j]) {
        if Some(bytes[j]) == quote {
            break;
        }
        j += 1;
    }
    if quote.is_none() {
        while j > val_start && bytes[j - 1] == b'.' {
            j -= 1;
        }
    }
    (j > val_start).then_some((val_start, j))
}

fn scan_private_keys(text: &str, out: &mut Vec<GuardrailMatch>) {
    const BEGIN: &str = "-----BEGIN ";
    const END_HDR: &str = "-----";

    let mut cursor = 0usize;
    while let Some(rel) = text.get(cursor..).and_then(|s| s.find(BEGIN)) {
        let start = cursor + rel;
        let after_begin = start + BEGIN.len();
        let Some(hdr_end_rel) = text.get(after_begin..).and_then(|s| s.find(END_HDR)) else {
            break;
        };
        let label = text
            .get(after_begin..after_begin + hdr_end_rel)
            .unwrap_or("");
        let hdr_full_end = after_begin + hdr_end_rel + END_HDR.len();

        let is_private_label = hdr_end_rel <= 40
            && !label.contains('\n')
            && matches!(
                label,
                "PRIVATE KEY"
                    | "RSA PRIVATE KEY"
                    | "EC PRIVATE KEY"
                    | "DSA PRIVATE KEY"
                    | "OPENSSH PRIVATE KEY"
                    | "ENCRYPTED PRIVATE KEY"
                    | "PKCS8 PRIVATE KEY"
                    | "PGP PRIVATE KEY BLOCK"
            );

        if !is_private_label {
            cursor = hdr_full_end;
            continue;
        }

        let end_marker = format!("-----END {label}-----");
        let end = if let Some(end_rel) = text.get(hdr_full_end..).and_then(|s| s.find(&end_marker))
        {
            hdr_full_end + end_rel + end_marker.len()
        } else {
            let bytes = text.as_bytes();
            let mut j = hdr_full_end;
            while j < bytes.len() && j - start < 8192 {
                let b = bytes[j];
                if b.is_ascii_alphanumeric()
                    || matches!(b, b'+' | b'/' | b'=' | b'\\' | b'\n' | b'\r')
                {
                    j += 1;
                } else {
                    break;
                }
            }
            j
        };

        out.push(GuardrailMatch {
            rule_id: RULE_SECRET_PRIVATE_KEY,
            category: EventCategory::SensitiveData,
            severity: Severity::Critical,
            start,
            end,
        });
        cursor = end;
    }
}

fn scan_aws_keys(text: &str, lower: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i + 20 <= n {
        let Some(rel) = bytes[i..=n - 20].iter().position(|&b| b == b'A') else {
            break;
        };
        i += rel;
        let prefix = bytes.get(i..i + 4);
        let is_aws_prefix = matches!(
            prefix,
            Some(b"AKIA") | Some(b"ASIA") | Some(b"ABIA") | Some(b"ACCA")
        );
        let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let right_ok = i + 20 == n || !is_ident_byte(bytes[i + 20]);
        if is_aws_prefix && left_ok && right_ok {
            let tail = bytes.get(i + 4..i + 20).unwrap_or(b"");
            if tail
                .iter()
                .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                out.push(GuardrailMatch {
                    rule_id: RULE_SECRET_AWS_ACCESS_KEY,
                    category: EventCategory::SensitiveData,
                    severity: Severity::Critical,
                    start: i,
                    end: i + 20,
                });
                i += 20;
                continue;
            }
        }
        i += 1;
    }

    let mut cursor = 0usize;
    const NEEDLE: &str = "aws_secret_access_key";
    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(NEEDLE)) {
        let key_end = cursor + rel + NEEDLE.len();
        if let Some((val_start, val_end)) = extract_assigned_value(bytes, key_end) {
            let val = bytes.get(val_start..val_end).unwrap_or(b"");
            if val.len() == 40
                && val
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'='))
                && shannon_entropy(val) >= 3.5
            {
                out.push(GuardrailMatch {
                    rule_id: RULE_SECRET_AWS_ACCESS_KEY,
                    category: EventCategory::SensitiveData,
                    severity: Severity::Critical,
                    start: val_start,
                    end: val_end,
                });
            }
        }
        cursor = key_end;
    }
}
