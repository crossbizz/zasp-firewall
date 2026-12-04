//! Fast input-to-payload matcher supporting URL, double-URL, JSON, and SQL-escaped variants.

use crate::input::{url_decode, InputSet};

/// Minimum length for general user input values to correlate against sink payloads.
pub const MIN_GENERAL_INPUT_LEN: usize = 3;

/// Maximum matches recorded per input variant to guarantee linear worst-case runtime.
const MAX_MATCHES_PER_VARIANT: usize = 16;

/// Maximum total matches collected across all inputs for one sink call.
const MAX_TOTAL_MATCHES: usize = 64;

/// Maximum cumulative haystack byte budget scanned across all input variants.
const MAX_SCAN_BYTE_BUDGET: usize = 4 * 1024 * 1024;

/// One occurrence of a captured user input inside a sink payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputMatch {
    pub entry_index: usize,
    pub start: usize,
    pub end: usize,
}

/// Find byte spans of captured user inputs occurring inside `payload`.
///
/// Returns an empty `Vec` immediately without allocating when `inputs` or `payload` is empty.
pub fn find_input_matches(inputs: &InputSet, payload: &str) -> Vec<InputMatch> {
    if inputs.is_empty() || payload.is_empty() {
        return Vec::new();
    }

    let payload_lower = ascii_lower_bytes(payload.as_bytes());
    let mut matches = Vec::new();
    let mut scanned_bytes = 0usize;

    'outer: for (entry_index, entry) in inputs.entries().iter().enumerate() {
        let raw = entry.value.as_str();
        let needs_variants = raw
            .bytes()
            .any(|b| matches!(b, b'%' | b'+' | b'\\' | b'\''));
        if !needs_variants {
            if matches.len() >= MAX_TOTAL_MATCHES || scanned_bytes >= MAX_SCAN_BYTE_BUDGET {
                break;
            }
            if is_matchable_candidate(raw) && raw.len() <= payload_lower.len() {
                scanned_bytes = scanned_bytes.saturating_add(payload_lower.len());
                collect_occurrences_str(&payload_lower, payload, raw, entry_index, &mut matches);
            }
            continue;
        }

        let variants = candidate_variants(raw);
        for variant in variants {
            if matches.len() >= MAX_TOTAL_MATCHES || scanned_bytes >= MAX_SCAN_BYTE_BUDGET {
                break 'outer;
            }
            if !is_matchable_candidate(&variant) || variant.len() > payload_lower.len() {
                continue;
            }
            scanned_bytes = scanned_bytes.saturating_add(payload_lower.len());
            collect_occurrences_str(&payload_lower, payload, &variant, entry_index, &mut matches);
        }
    }

    matches
}

fn is_matchable_candidate(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.len() >= MIN_GENERAL_INPUT_LEN {
        return true;
    }
    if trimmed.len() == 2 {
        return matches!(trimmed, "';" | "'#" | "\";" | "\"#" | "`;" | "`#" | "..");
    }
    false
}

fn ascii_lower_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(u8::to_ascii_lowercase).collect()
}

fn collect_occurrences_str(
    haystack_lower: &[u8],
    original_payload: &str,
    variant: &str,
    entry_index: usize,
    out: &mut Vec<InputMatch>,
) {
    let vbytes = variant.as_bytes();
    if vbytes.len() <= 256 {
        let mut stack_buf = [0u8; 256];
        for (dst, &src) in stack_buf.iter_mut().zip(vbytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        collect_occurrences(
            haystack_lower,
            original_payload,
            &stack_buf[..vbytes.len()],
            entry_index,
            out,
        );
    } else {
        let needle = ascii_lower_bytes(vbytes);
        collect_occurrences(haystack_lower, original_payload, &needle, entry_index, out);
    }
}

fn collect_occurrences(
    haystack_lower: &[u8],
    original_payload: &str,
    needle_lower: &[u8],
    entry_index: usize,
    out: &mut Vec<InputMatch>,
) {
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > haystack_lower.len() {
        return;
    }
    let first = needle_lower[0];
    let last = needle_lower[nlen - 1];
    let mut pos = 0usize;
    let mut found_count = 0usize;
    let limit = haystack_lower.len() - nlen;

    while pos <= limit && found_count < MAX_MATCHES_PER_VARIANT {
        let Some(rel) = haystack_lower[pos..=limit].iter().position(|&b| b == first) else {
            break;
        };
        let cand = pos + rel;
        if haystack_lower[cand + nlen - 1] == last
            && &haystack_lower[cand..cand + nlen] == needle_lower
        {
            let end = cand + nlen;
            if original_payload.is_char_boundary(cand) && original_payload.is_char_boundary(end) {
                let candidate = InputMatch {
                    entry_index,
                    start: cand,
                    end,
                };
                if !out.contains(&candidate) {
                    out.push(candidate);
                    found_count += 1;
                }
            }
        }
        pos = cand + 1;
    }
}

/// Produce deduplicated raw, decoded, and SQL-escaped search variants for one user input.
pub fn candidate_variants(raw: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(6);
    push_unique(&mut out, raw.to_string());

    if raw.contains('%') || raw.contains('+') {
        let dec1 = url_decode(raw, false);
        push_unique(&mut out, dec1.clone());
        if raw.contains('+') {
            push_unique(&mut out, url_decode(raw, true));
        }
        if dec1.contains('%') {
            push_unique(&mut out, url_decode(&dec1, false));
        }
    }

    if raw.contains('\\') {
        if let Some(unescaped) = json_unescape_string(raw) {
            push_unique(&mut out, unescaped);
        }
    }

    // Add SQL-escaped and POSIX shell-escaped forms so properly escaped literals
    // (`O''Brien`, `O\'Brien`, `O'"'"'Brien`) map cleanly into their single enclosing token.
    if raw.contains('\'') {
        push_unique(&mut out, raw.replace('\'', "''"));
        push_unique(&mut out, raw.replace('\\', "\\\\").replace('\'', "\\'"));
        push_unique(&mut out, raw.replace('\'', "'\"'\"'"));
        push_unique(&mut out, raw.replace('\'', "'\\''"));
    }

    out
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn json_unescape_string(raw: &str) -> Option<String> {
    let quoted = format!("\"{}\"", raw.replace('"', "\\\""));
    serde_json::from_str::<String>(&quoted).ok()
}
