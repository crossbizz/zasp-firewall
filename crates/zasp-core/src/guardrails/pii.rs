//! Linear-time PII detectors: `pii.us_ssn` and `pii.credit_card` (strict Luhn + ISO 7812 BIN).

use crate::event::{EventCategory, Severity};
use crate::guardrails::{GuardrailMatch, RULE_PII_CREDIT_CARD, RULE_PII_US_SSN};

/// Scan `text` for all 4 canonical PII rules (`pii.us_ssn`, `pii.credit_card`, `pii.email`, `pii.phone`).
pub fn scan_pii(text: &str, out: &mut Vec<GuardrailMatch>) {
    scan_credit_cards(text, out);
    scan_us_ssns(text, out);
    crate::guardrails::pii_contact::scan_emails(text, out);
    crate::guardrails::pii_contact::scan_phones(text, out);
}

pub(crate) fn byte_at(bytes: &[u8], idx: usize) -> Option<u8> {
    bytes.get(idx).copied()
}

pub(crate) fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn is_numeric_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let Some(prev) = byte_at(bytes, start - 1) else {
        return true;
    };
    if is_word_byte(prev) || prev == b'+' || prev == b'.' {
        return false;
    }
    // Reject continuation of multi-segment hyphenated IDs like `99-123-45-6789`.
    if prev == b'-' && start >= 2 {
        if let Some(prev2) = byte_at(bytes, start - 2) {
            if prev2.is_ascii_alphanumeric() {
                return false;
            }
        }
    }
    true
}

pub(crate) fn is_numeric_right_boundary(bytes: &[u8], end: usize) -> bool {
    let Some(next) = byte_at(bytes, end) else {
        return true;
    };
    if is_word_byte(next) {
        return false;
    }
    // Reject continuation like `123-45-6789-01` or `123.456.7890.1`.
    if (next == b'-' || next == b'.') && end + 1 < bytes.len() {
        if let Some(next2) = byte_at(bytes, end + 1) {
            if next2.is_ascii_alphanumeric() {
                return false;
            }
        }
    }
    true
}

/// Strict Luhn checksum verification (ISO/IEC 7812).
pub fn luhn_valid(digits: &[u8]) -> bool {
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        if d > 9 {
            return false;
        }
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

fn prefix_u32(digits: &[u8], count: usize) -> Option<u32> {
    if digits.len() < count {
        return None;
    }
    let mut val = 0u32;
    for &d in digits.get(..count)? {
        val = val * 10 + u32::from(d);
    }
    Some(val)
}

/// Validate standard ISO/IEC 7812 issuer BIN prefix and allowed digit length.
fn valid_card_issuer(digits: &[u8]) -> bool {
    let len = digits.len();
    let Some(p1) = prefix_u32(digits, 1) else {
        return false;
    };
    let Some(p2) = prefix_u32(digits, 2) else {
        return false;
    };
    let Some(p3) = prefix_u32(digits, 3) else {
        return false;
    };
    let Some(p4) = prefix_u32(digits, 4) else {
        return false;
    };
    let Some(p6) = prefix_u32(digits, 6) else {
        return false;
    };

    if p1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    if ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16 {
        return true;
    }
    if (p2 == 34 || p2 == 37) && len == 15 {
        return true;
    }
    if (p4 == 6011 || (644..=649).contains(&p3) || p2 == 65 || (622126..=622925).contains(&p6))
        && (len == 16 || len == 19)
    {
        return true;
    }
    if ((300..=305).contains(&p3) || p2 == 36 || p2 == 38 || p2 == 39)
        && matches!(len, 14 | 16 | 19)
    {
        return true;
    }
    if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    if p2 == 62 && (16..=19).contains(&len) {
        return true;
    }
    if (matches!(p4, 5018 | 5020 | 5038 | 5893 | 6304 | 6759) || (6761..=6763).contains(&p4))
        && (13..=19).contains(&len)
    {
        return true;
    }
    false
}

fn scan_credit_cards(text: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if !bytes[i].is_ascii_digit() || !is_numeric_left_boundary(bytes, i) {
            i += 1;
            continue;
        }

        let start = i;
        let mut j = i;
        let mut digits = [0u8; 25];
        let mut digit_len = 0usize;
        let mut sep: Option<u8> = None;
        let mut valid_grouping = true;
        let mut group_len = 0usize;

        while j < n {
            let b = bytes[j];
            if b.is_ascii_digit() {
                if digit_len >= 24 {
                    valid_grouping = false;
                    break;
                }
                digits[digit_len] = b - b'0';
                digit_len += 1;
                group_len += 1;
                j += 1;
            } else if (b == b'-' || b == b' ')
                && j + 1 < n
                && bytes[j + 1].is_ascii_digit()
                && (sep.is_none() || sep == Some(b))
            {
                if !(2..=6).contains(&group_len) {
                    break;
                }
                sep = Some(b);
                group_len = 0;
                j += 1;
            } else {
                break;
            }
        }

        if sep.is_some() && !(1..=6).contains(&group_len) {
            valid_grouping = false;
        }

        let dslice = &digits[..digit_len];
        if valid_grouping
            && (13..=19).contains(&digit_len)
            && is_numeric_right_boundary(bytes, j)
            && valid_card_issuer(dslice)
            && luhn_valid(dslice)
        {
            out.push(GuardrailMatch {
                rule_id: RULE_PII_CREDIT_CARD,
                category: EventCategory::SensitiveData,
                severity: Severity::High,
                start,
                end: j,
            });
            i = j;
        } else if sep == Some(b'-') || ((13..=19).contains(&digit_len) && valid_card_issuer(dslice))
        {
            i = j;
        } else {
            while i < n && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
    }
}

fn is_valid_ssn_parts(area: u16, group: u16, serial: u16) -> bool {
    (1..=899).contains(&area) && area != 666 && group >= 1 && serial >= 1
}

fn parse_digits_u16(slice: &[u8]) -> Option<u16> {
    let mut val = 0u16;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u16::from(b - b'0');
    }
    Some(val)
}

fn has_ssn_context(text: &str, start: usize) -> bool {
    let mut safe_start = start.saturating_sub(36);
    while safe_start < start && !text.is_char_boundary(safe_start) {
        safe_start += 1;
    }
    let Some(prefix) = text.get(safe_start..start) else {
        return false;
    };
    let lower = prefix.to_ascii_lowercase();
    lower.contains("ssn")
        || lower.contains("social security")
        || lower.contains("social_security")
        || lower.contains("taxpayer")
        || lower.contains("tin")
}

fn scan_us_ssns(text: &str, out: &mut Vec<GuardrailMatch>) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i + 9 <= n {
        if !bytes[i].is_ascii_digit() || !is_numeric_left_boundary(bytes, i) {
            i += 1;
            continue;
        }

        if i + 11 <= n {
            let sep = bytes[i + 3];
            if (sep == b'-' || sep == b' ')
                && bytes[i + 6] == sep
                && is_numeric_right_boundary(bytes, i + 11)
            {
                if let (Some(area), Some(group), Some(serial)) = (
                    bytes.get(i..i + 3).and_then(parse_digits_u16),
                    bytes.get(i + 4..i + 6).and_then(parse_digits_u16),
                    bytes.get(i + 7..i + 11).and_then(parse_digits_u16),
                ) {
                    if is_valid_ssn_parts(area, group, serial) {
                        out.push(GuardrailMatch {
                            rule_id: RULE_PII_US_SSN,
                            category: EventCategory::SensitiveData,
                            severity: Severity::High,
                            start: i,
                            end: i + 11,
                        });
                        i += 11;
                        continue;
                    }
                }
            }
        }

        if is_numeric_right_boundary(bytes, i + 9) && has_ssn_context(text, i) {
            if let (Some(area), Some(group), Some(serial)) = (
                bytes.get(i..i + 3).and_then(parse_digits_u16),
                bytes.get(i + 3..i + 5).and_then(parse_digits_u16),
                bytes.get(i + 5..i + 9).and_then(parse_digits_u16),
            ) {
                if is_valid_ssn_parts(area, group, serial) {
                    out.push(GuardrailMatch {
                        rule_id: RULE_PII_US_SSN,
                        category: EventCategory::SensitiveData,
                        severity: Severity::High,
                        start: i,
                        end: i + 9,
                    });
                    i += 9;
                    continue;
                }
            }
        }

        while i + 9 <= n && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
}
