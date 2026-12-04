//! Input-correlated prototype pollution detector for JSON, query, and form ingress payloads.
//!
//! Targets JavaScript prototype chain mutation keys (`__proto__`, `constructor.prototype`,
//! `Object.prototype`, bracket/dot `prototype[...]`/`prototype....` paths, URL-encoded and
//! Unicode-escaped variants) ONLY in object/parameter key positions — never flagging benign
//! prose or scalar values mentioning `"prototype"` or `"constructor"`.

use crate::input::{url_decode, InputEntry, InputSet};
use crate::verdict::InputMatchRef;
use serde_json::Value;

/// Rule identifier for prototype pollution.
pub const RULE_PROTOTYPE_POLLUTION: &str = "prototype_pollution";

const BUILTIN_PROTOTYPE_OWNERS: &[&str] = &[
    "Object", "Array", "Function", "String", "Number", "Boolean", "RegExp", "Error", "Promise",
];

/// Detect prototype pollution targeting keys/paths in structured JSON, query, or form payloads.
pub fn detect_prototype_pollution(
    inputs: &InputSet,
    dialect: Option<&str>,
    payload: &str,
) -> Option<InputMatchRef> {
    if inputs.is_empty() || payload.is_empty() {
        return None;
    }

    // Ultra-fast byte pre-scan: zero allocations on the common benign allow path.
    if !may_contain_prototype_vector(payload) {
        return None;
    }

    let trimmed = payload.trim();
    let prefer_json = dialect.is_some_and(|d| d.eq_ignore_ascii_case("json"))
        || trimmed.starts_with('{')
        || trimmed.starts_with('[');

    if prefer_json {
        if let Ok(doc) = serde_json::from_str::<Value>(trimmed) {
            if let Some(offending_key) = find_dangerous_json_key(&doc, false) {
                return correlate_input(inputs, payload, &offending_key);
            }
            return None;
        }
        // Fallback for malformed/truncated JSON carrying raw keys.
        if let Some(offending_key) = scan_malformed_json_keys(trimmed) {
            return correlate_input(inputs, payload, &offending_key);
        }
        return None;
    }

    // Query string / form-urlencoded / dot-or-bracket key path payload.
    if let Some(offending_key) = find_dangerous_query_key(trimmed) {
        return correlate_input(inputs, payload, &offending_key);
    }

    None
}

/// Zero-allocation fast pre-check on raw bytes: returns `false` when `payload` is
/// guaranteed NOT to contain any prototype pollution vector, allowing callers to skip
/// full JSON serialization and input allocation on the common benign allow path.
pub fn quick_may_pollute_prototype_bytes(dialect: Option<&str>, payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let is_kv =
        dialect.is_some_and(|d| d.eq_ignore_ascii_case("query") || d.eq_ignore_ascii_case("form"));
    if is_kv {
        let mut slice = payload;
        while let Some(&first) = slice.first() {
            if first == b'?' || first == b'#' {
                slice = &slice[1..];
            } else {
                break;
            }
        }
        for part in slice.split(|&b| b == b'&') {
            if part.is_empty() {
                continue;
            }
            let key = match part.iter().position(|&b| b == b'=') {
                Some(eq) => &part[..eq],
                None => part,
            };
            if may_contain_prototype_vector_bytes(key) {
                return true;
            }
        }
        return false;
    }
    may_contain_prototype_vector_bytes(payload)
}

fn may_contain_prototype_vector(payload: &str) -> bool {
    may_contain_prototype_vector_bytes(payload.as_bytes())
}

fn may_contain_prototype_vector_bytes(bytes: &[u8]) -> bool {
    if bytes.contains(&b'%') || bytes.contains(&b'\\') {
        return true;
    }
    contains_ascii_icase(bytes, b"proto") || contains_ascii_icase(bytes, b"constructor")
}

fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut matched = true;
            for j in 1..nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn find_dangerous_json_key(val: &Value, parent_is_constructor: bool) -> Option<String> {
    match val {
        Value::Object(map) => {
            for (raw_key, subval) in map {
                let decoded = decode_key_path(raw_key);
                let segments = split_path_segments(&decoded);
                if is_dangerous_segment_path(&segments) {
                    return Some(raw_key.clone());
                }
                if parent_is_constructor
                    && segments.first().map(String::as_str) == Some("prototype")
                {
                    return Some(format!("constructor.{raw_key}"));
                }
                let next_is_ctor = raw_key == "constructor"
                    || segments.last().map(String::as_str) == Some("constructor");
                if let Some(nested) = find_dangerous_json_key(subval, next_is_ctor) {
                    return Some(nested);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = find_dangerous_json_key(item, false) {
                    return Some(nested);
                }
            }
            None
        }
        _ => None,
    }
}

fn scan_malformed_json_keys(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                i += 1;
            }
            let end = i;
            if i < bytes.len() {
                i += 1;
            }
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b':') {
                if let Some(raw_key) = raw.get(start..end) {
                    let decoded = decode_key_path(raw_key);
                    let segments = split_path_segments(&decoded);
                    if is_dangerous_segment_path(&segments) {
                        return Some(decoded);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn find_dangerous_query_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches(['?', '#']);
    for part in trimmed.split('&') {
        if part.is_empty() {
            continue;
        }
        let key_part = match part.find('=') {
            Some(eq) => part.get(..eq).unwrap_or(""),
            None => part,
        };
        if key_part.is_empty() {
            continue;
        }
        let decoded = decode_key_path(key_part);
        let segments = split_path_segments(&decoded);
        if is_dangerous_segment_path(&segments) {
            return Some(key_part.to_string());
        }
    }
    None
}

fn is_dangerous_segment_path(segments: &[String]) -> bool {
    if segments.is_empty() {
        return false;
    }
    if segments.iter().any(|seg| seg == "__proto__") {
        return true;
    }
    for pair in segments.windows(2) {
        let first = pair[0].as_str();
        let second = pair[1].as_str();
        if first == "constructor" && second == "prototype" {
            return true;
        }
        if second == "prototype" && BUILTIN_PROTOTYPE_OWNERS.contains(&first) {
            return true;
        }
    }
    // Direct dot/bracket property path targeting `prototype.<prop>` or `prototype[<prop>]`.
    if segments.len() >= 2 && segments[0] == "prototype" {
        return true;
    }
    false
}

fn split_path_segments(decoded: &str) -> Vec<String> {
    decoded
        .split(['.', '[', ']', '\'', '"'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn decode_key_path(raw: &str) -> String {
    let mut cur = raw.to_string();
    if cur.contains('%') {
        let dec1 = url_decode(&cur, false);
        cur = if dec1.contains('%') {
            url_decode(&dec1, false)
        } else {
            dec1
        };
    }
    if cur.contains('\\') {
        cur = unescape_js_unicode(&cur);
    }
    cur
}

fn unescape_js_unicode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'u' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(close_rel) = bytes
                            .get(i + 3..)
                            .and_then(|s| s.iter().position(|&b| b == b'}'))
                        {
                            let hex_end = i + 3 + close_rel;
                            if let Some(hex_str) = raw.get(i + 3..hex_end) {
                                if let Some(ch) = u32::from_str_radix(hex_str, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                {
                                    out.push(ch);
                                    i = hex_end + 1;
                                    continue;
                                }
                            }
                        }
                    } else if let Some(hex_str) = raw.get(i + 2..i + 6) {
                        if let Some(ch) = u32::from_str_radix(hex_str, 16)
                            .ok()
                            .and_then(char::from_u32)
                        {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                b'x' => {
                    if let Some(hex_str) = raw.get(i + 2..i + 4) {
                        if let Ok(code) = u8::from_str_radix(hex_str, 16) {
                            out.push(char::from(code));
                            i += 4;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn correlate_input(inputs: &InputSet, payload: &str, offending_key: &str) -> Option<InputMatchRef> {
    let trimmed_payload = payload.trim();
    let decoded_key = decode_key_path(offending_key);

    for entry in inputs.entries() {
        if input_correlates(entry, trimmed_payload, offending_key, &decoded_key) {
            return Some(InputMatchRef {
                source: entry.source,
                path: entry.path.clone(),
            });
        }
    }
    None
}

fn input_correlates(
    entry: &InputEntry,
    trimmed_payload: &str,
    offending_key: &str,
    decoded_key: &str,
) -> bool {
    // 1. Entry's own structured path targets a prototype key (e.g. `query.__proto__.polluted`).
    let path_decoded = decode_key_path(&entry.path);
    if is_dangerous_segment_path(&split_path_segments(&path_decoded)) {
        return true;
    }

    let raw_val = entry.value.trim();
    if raw_val.is_empty() {
        return false;
    }

    // 2. Entry value equals the raw payload (e.g. raw HTTP body / query string).
    if raw_val == trimmed_payload
        || raw_val.trim_start_matches('?') == trimmed_payload.trim_start_matches('?')
    {
        return true;
    }

    // 3. Entry value (raw or decoded) mentions the offending key or targets a prototype path.
    if raw_val.contains(offending_key) {
        return true;
    }
    let val_decoded = decode_key_path(raw_val);
    if val_decoded.contains(decoded_key) || val_decoded.contains("__proto__") {
        return true;
    }
    if val_decoded.contains("constructor") && val_decoded.contains("prototype") {
        return true;
    }
    if is_dangerous_segment_path(&split_path_segments(&val_decoded)) {
        return true;
    }

    false
}
