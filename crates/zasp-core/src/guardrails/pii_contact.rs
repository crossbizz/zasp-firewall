//! Linear-time contact PII detectors: `pii.email` and `pii.phone`.

use crate::event::{EventCategory, Severity};
use crate::guardrails::pii::{
    byte_at, is_numeric_left_boundary, is_numeric_right_boundary, is_word_byte,
};
use crate::guardrails::{GuardrailMatch, RULE_PII_EMAIL, RULE_PII_PHONE};

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

fn preceded_by_url_scheme(bytes: &[u8], local_start: usize) -> bool {
    let mut k = local_start;
    while k > 0 {
        let b = bytes[k - 1];
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'(' | b'<' | b'[' | b',') {
            break;
        }
        if k >= 3 && bytes.get(k - 3..k) == Some(b"://") {
            return true;
        }
        k -= 1;
    }
    false
}

fn valid_email_local(slice: &[u8]) -> bool {
    if slice.is_empty() || slice.len() > 64 {
        return false;
    }
    if slice.first() == Some(&b'.') || slice.last() == Some(&b'.') {
        return false;
    }
    let mut prev_dot = false;
    for &b in slice {
        if !is_email_local_byte(b) {
            return false;
        }
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    true
}

fn valid_email_domain(slice: &[u8]) -> bool {
    if slice.len() < 4 || slice.len() > 253 {
        return false;
    }
    if slice.first() == Some(&b'.') || slice.last() == Some(&b'.') {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label: &[u8] = b"";
    for label in slice.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.first() == Some(&b'-') || label.last() == Some(&b'-') {
            return false;
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return false;
    }
    (2..=24).contains(&last_label.len()) && last_label.iter().all(|b| b.is_ascii_alphabetic())
}

pub(crate) fn scan_emails(text: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        let Some(rel) = bytes[i..].iter().position(|&b| b == b'@') else {
            break;
        };
        i += rel;

        let mut local_start = i;
        while local_start > 0 && is_email_local_byte(bytes[local_start - 1]) {
            local_start -= 1;
        }
        let mut domain_end = i + 1;
        while domain_end < n && is_domain_byte(bytes[domain_end]) {
            domain_end += 1;
        }
        while domain_end > i + 1 && bytes[domain_end - 1] == b'.' {
            domain_end -= 1;
        }

        let local = bytes.get(local_start..i).unwrap_or(b"");
        let domain = bytes.get(i + 1..domain_end).unwrap_or(b"");

        let is_git_scp = bytes.get(domain_end) == Some(&b':')
            && bytes
                .get(domain_end + 1)
                .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'/' || b == b'~');

        let left_ok = local_start == 0
            || (!is_email_local_byte(bytes[local_start - 1]) && bytes[local_start - 1] != b'@');
        let right_ok = domain_end == n || !is_word_byte(bytes[domain_end]);

        if left_ok
            && right_ok
            && !is_git_scp
            && !preceded_by_url_scheme(bytes, local_start)
            && valid_email_local(local)
            && valid_email_domain(domain)
        {
            out.push(GuardrailMatch {
                rule_id: RULE_PII_EMAIL,
                category: EventCategory::SensitiveData,
                severity: Severity::Medium,
                start: local_start,
                end: domain_end,
            });
            i = domain_end;
        } else {
            i += 1;
        }
    }
}

fn has_phone_context(text: &str, start: usize) -> bool {
    let mut safe_start = start.saturating_sub(24);
    while safe_start < start && !text.is_char_boundary(safe_start) {
        safe_start += 1;
    }
    let Some(prefix) = text.get(safe_start..start) else {
        return false;
    };
    let lower = prefix.to_ascii_lowercase();
    lower.contains("phone")
        || lower.contains("tel")
        || lower.contains("mobile")
        || lower.contains("cell")
        || lower.contains("fax")
        || lower.contains("call")
}

fn is_valid_nanp_area_exchange(area0: u8, exch0: u8) -> bool {
    (b'2'..=b'9').contains(&area0) && (b'2'..=b'9').contains(&exch0)
}

pub(crate) fn scan_phones(text: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if b == b'+' && i + 1 < n && (b'1'..=b'9').contains(&bytes[i + 1]) {
            let left_ok = i == 0 || (!is_word_byte(bytes[i - 1]) && bytes[i - 1] != b'+');
            if left_ok {
                if let Some(end) = match_e164_phone(bytes, i) {
                    out.push(GuardrailMatch {
                        rule_id: RULE_PII_PHONE,
                        category: EventCategory::SensitiveData,
                        severity: Severity::Medium,
                        start: i,
                        end,
                    });
                    i = end;
                    continue;
                }
            }
        }

        if b == b'(' && i + 13 <= n {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if left_ok {
                if let Some(end) = match_paren_nanp(bytes, i) {
                    out.push(GuardrailMatch {
                        rule_id: RULE_PII_PHONE,
                        category: EventCategory::SensitiveData,
                        severity: Severity::Medium,
                        start: i,
                        end,
                    });
                    i = end;
                    continue;
                }
            }
        }

        if b.is_ascii_digit() && is_numeric_left_boundary(bytes, i) {
            if let Some(end) = match_formatted_nanp(bytes, i) {
                out.push(GuardrailMatch {
                    rule_id: RULE_PII_PHONE,
                    category: EventCategory::SensitiveData,
                    severity: Severity::Medium,
                    start: i,
                    end,
                });
                i = end;
                continue;
            }
            if i + 10 <= n
                && is_numeric_right_boundary(bytes, i + 10)
                && bytes
                    .get(i..i + 10)
                    .is_some_and(|s| s.iter().all(|c| c.is_ascii_digit()))
                && is_valid_nanp_area_exchange(bytes[i], bytes[i + 3])
                && has_phone_context(text, i)
            {
                out.push(GuardrailMatch {
                    rule_id: RULE_PII_PHONE,
                    category: EventCategory::SensitiveData,
                    severity: Severity::Medium,
                    start: i,
                    end: i + 10,
                });
                i += 10;
                continue;
            }
        }

        i += 1;
    }
}

fn match_e164_phone(bytes: &[u8], start: usize) -> Option<usize> {
    let n = bytes.len();
    let mut j = start + 1;
    let mut digit_count = 0usize;
    let mut last_was_sep = false;
    let mut open_paren = false;

    while j < n {
        let b = bytes[j];
        if b.is_ascii_digit() {
            digit_count += 1;
            last_was_sep = false;
            j += 1;
            if digit_count > 15 {
                return None;
            }
        } else if (b == b' ' || b == b'-' || b == b'.') && !last_was_sep && digit_count > 0 {
            if let Some(next) = byte_at(bytes, j + 1) {
                if next.is_ascii_digit() || (next == b'(' && !open_paren) {
                    last_was_sep = true;
                    j += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        } else if b == b'(' && !open_paren && digit_count <= 3 {
            open_paren = true;
            last_was_sep = true;
            j += 1;
        } else if b == b')' && open_paren && !last_was_sep {
            open_paren = false;
            last_was_sep = false;
            j += 1;
        } else {
            break;
        }
    }

    if open_paren || !(10..=15).contains(&digit_count) || !is_numeric_right_boundary(bytes, j) {
        return None;
    }
    if bytes.get(start + 1) == Some(&b'1') {
        let mut digits = [0u8; 15];
        let mut k = 0usize;
        for &c in bytes.get(start + 1..j)? {
            if c.is_ascii_digit() && k < digits.len() {
                digits[k] = c;
                k += 1;
            }
        }
        if k != 11 || !is_valid_nanp_area_exchange(digits[1], digits[4]) {
            return None;
        }
    }
    Some(j)
}

fn match_paren_nanp(bytes: &[u8], start: usize) -> Option<usize> {
    let area = bytes.get(start + 1..start + 4)?;
    if !area.iter().all(|b| b.is_ascii_digit()) || bytes.get(start + 4) != Some(&b')') {
        return None;
    }
    let mut j = start + 5;
    if bytes.get(j) == Some(&b' ') {
        j += 1;
    }
    let exch = bytes.get(j..j + 3)?;
    if !exch.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sep = *bytes.get(j + 3)?;
    if sep != b'-' && sep != b' ' && sep != b'.' {
        return None;
    }
    let sub = bytes.get(j + 4..j + 8)?;
    if !sub.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let end = j + 8;
    if !is_valid_nanp_area_exchange(area[0], exch[0]) || !is_numeric_right_boundary(bytes, end) {
        return None;
    }
    Some(end)
}

fn match_formatted_nanp(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 12 > bytes.len() {
        return None;
    }
    let sep = bytes[start + 3];
    if (sep != b'-' && sep != b'.') || bytes[start + 7] != sep {
        return None;
    }
    let area = bytes.get(start..start + 3)?;
    let exch = bytes.get(start + 4..start + 7)?;
    let sub = bytes.get(start + 8..start + 12)?;
    if !area.iter().all(|b| b.is_ascii_digit())
        || !exch.iter().all(|b| b.is_ascii_digit())
        || !sub.iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if !is_valid_nanp_area_exchange(area[0], exch[0]) {
        return None;
    }
    let end = start + 12;
    is_numeric_right_boundary(bytes, end).then_some(end)
}
