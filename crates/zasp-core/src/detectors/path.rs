//! Input-correlated path traversal detector (POSIX and Windows).
//!
//! Handles multi-layer URL decoding (including CVE-2021-41773 / CVE-2021-42013 nested encoding),
//! overlong UTF-8 encodings, fullwidth/Unicode slash and dot homoglyphs, null-byte truncation,
//! Windows backslashes/drive letters/UNC/device prefixes, Tomcat `;` path parameters (`..;`),
//! and pre-normalized paths (e.g. Node `path.join` / `path.resolve`).

use crate::input::{url_decode, InputEntry, InputSet};
use crate::matcher::find_input_matches;
use crate::verdict::InputMatchRef;

/// Rule identifier for path traversal.
pub const RULE_PATH_TRAVERSAL: &str = "path_traversal";

/// Analyze a filesystem path sink payload against captured user inputs.
pub fn detect_path_traversal(
    inputs: &InputSet,
    _dialect: Option<&str>,
    payload: &str,
) -> Option<InputMatchRef> {
    if inputs.is_empty() || payload.is_empty() {
        return None;
    }

    let decoded_payload = decode_path_layers(payload);

    // 1. Check direct matches on both the raw payload and the fully decoded payload.
    for candidate_payload in [payload, decoded_payload.as_str()] {
        let matches = find_input_matches(inputs, candidate_payload);
        for m in matches {
            let Some(entry) = inputs.entries().get(m.entry_index) else {
                continue;
            };
            let prefix = candidate_payload.get(..m.start).unwrap_or("");
            let matched_slice = candidate_payload.get(m.start..m.end).unwrap_or("");
            if is_traversal_match(prefix, matched_slice, candidate_payload, &entry.value) {
                return Some(InputMatchRef {
                    source: entry.source,
                    path: entry.path.clone(),
                });
            }
        }
    }

    // 2. Check decoded user inputs directly against decoded payload (handles partial mixed encodings
    //    like `%252e%252e%252f` -> `/%2e%2e/` where intermediate layers differ from raw variants),
    //    AND pre-normalized paths (e.g., Node `path.join(base, "../../etc/passwd") -> "/etc/passwd"`).
    for entry in inputs.entries() {
        if let Some(found) = check_decoded_and_prenormalized(entry, &decoded_payload) {
            return Some(found);
        }
    }

    None
}

fn check_decoded_and_prenormalized(
    entry: &InputEntry,
    decoded_payload: &str,
) -> Option<InputMatchRef> {
    let decoded_input = decode_path_layers(&entry.value);
    if decoded_input.len() < 2 {
        return None;
    }

    // Direct case-insensitive substring check of decoded input inside decoded payload.
    let payload_lower = decoded_payload.to_ascii_lowercase();
    let input_lower = decoded_input.to_ascii_lowercase();
    if let Some(pos) = payload_lower.find(&input_lower) {
        let end = pos + input_lower.len();
        if decoded_payload.is_char_boundary(pos) && decoded_payload.is_char_boundary(end) {
            let prefix = decoded_payload.get(..pos).unwrap_or("");
            let matched_slice = decoded_payload.get(pos..end).unwrap_or("");
            if is_traversal_match(prefix, matched_slice, decoded_payload, &entry.value) {
                return Some(InputMatchRef {
                    source: entry.source,
                    path: entry.path.clone(),
                });
            }
        }
    }

    // Pre-normalized escape check: if the user input itself escapes above its own root
    // (`leading_pops > 0`, e.g., `../../etc/passwd` -> 2 pops + `["etc", "passwd"]`), and the
    // normalized payload ends with those exact trailing segments on a segment boundary, block!
    let (leading_pops, trailing_segs) = analyze_relative_escape(&decoded_input);
    if leading_pops > 0 && !trailing_segs.is_empty() {
        let (_, payload_segs) = parse_and_normalize_path(decoded_payload);
        if ends_with_segments_ci(&payload_segs, &trailing_segs) {
            return Some(InputMatchRef {
                source: entry.source,
                path: entry.path.clone(),
            });
        }
    }

    None
}

fn is_traversal_match(
    prefix: &str,
    matched_slice: &str,
    full_payload: &str,
    raw_input: &str,
) -> bool {
    let decoded_raw_input = decode_path_layers(raw_input);
    let decoded_matched = decode_path_layers(matched_slice);
    let decoded_prefix = decode_path_layers(prefix);
    let decoded_full = decode_path_layers(full_payload);

    // 1. Null-byte truncation in user-controlled path component is always traversal/bypass.
    if decoded_matched.contains('\0') || decoded_raw_input.contains('\0') {
        return true;
    }

    // 2. Absolute / UNC / Windows drive / device prefix supplied by user input.
    if decoded_prefix.is_empty() && is_absolute_or_device_path(&decoded_matched) {
        return true;
    }
    if is_windows_drive_or_unc_or_device(&decoded_matched) {
        return true;
    }

    // 3. Base-directory escape test via canonical segment stack simulation.
    escapes_base_directory(&decoded_prefix, &decoded_full)
}

fn escapes_base_directory(prefix: &str, full_path: &str) -> bool {
    let prefix_ends_with_sep = prefix.ends_with('/') || prefix.ends_with('\\');
    let (prefix_root, mut base_segs) = parse_and_normalize_path(prefix);
    let has_partial_prefix_segment = !prefix.is_empty() && !prefix_ends_with_sep;
    if has_partial_prefix_segment {
        // E.g. prefix = "/var/www/uploads/file_" -> containing directory is "/var/www/uploads"
        base_segs.pop();
    }
    let base_depth = base_segs.len();

    let (full_root, rest) = split_root_prefix(full_path);
    // If full path switched root kind unexpectedly relative to a non-empty prefix, block.
    if !prefix.is_empty() && full_root != prefix_root && full_root != PathRoot::Relative {
        return true;
    }

    // Walk segments of `full_path` after the prefix boundary and ensure depth NEVER drops below
    // `base_depth` while traversing user-controlled segments.
    let prefix_body_len = strip_root_len(prefix);
    let full_body_start = strip_root_len(full_path);
    let prefix_body = prefix.get(prefix_body_len..).unwrap_or("");
    let full_body = full_path.get(full_body_start..).unwrap_or(rest);

    // Rebuild stack from prefix up to `prefix_body`, then track user suffix segments.
    let mut stack: Vec<String> = Vec::new();
    for seg in split_segments(prefix_body) {
        apply_segment(&mut stack, seg);
    }

    let suffix =
        if full_body.len() >= prefix_body.len() && full_body.is_char_boundary(prefix_body.len()) {
            &full_body[prefix_body.len()..]
        } else {
            full_body
        };

    // If `prefix_body` ended mid-segment (e.g. `uploads/file_`) and `suffix` starts without a
    // separator (e.g. `2026.pdf` or `../../../etc`), merge or step properly.
    let mut suffix_iter = split_segments_preserve_leading_sep(suffix);
    if has_partial_prefix_segment {
        if let Some((attached, first_seg)) = suffix_iter.next() {
            if attached {
                // Appended onto the last segment pushed by `prefix_body`.
                if let Some(last) = stack.last_mut() {
                    last.push_str(first_seg);
                    if is_parent_segment(last) {
                        stack.pop();
                        if stack.pop().is_none() || stack.len() < base_depth {
                            return true;
                        }
                    }
                } else if apply_user_segment(&mut stack, first_seg, base_depth) {
                    return true;
                }
            } else if apply_user_segment(&mut stack, first_seg, base_depth) {
                return true;
            }
        }
    }

    for (_, seg) in suffix_iter {
        if apply_user_segment(&mut stack, seg, base_depth) {
            return true;
        }
    }

    // Final check: normalized stack must still have `base_segs` as a prefix.
    if stack.len() < base_segs.len() {
        return true;
    }
    for (b, s) in base_segs.iter().zip(stack.iter()) {
        if !b.eq_ignore_ascii_case(s) {
            return true;
        }
    }
    false
}

fn apply_segment(stack: &mut Vec<String>, seg: &str) {
    if seg.is_empty() || seg == "." {
        return;
    }
    if is_parent_segment(seg) {
        stack.pop();
    } else {
        stack.push(seg.to_string());
    }
}

fn apply_user_segment(stack: &mut Vec<String>, seg: &str, base_depth: usize) -> bool {
    if seg.is_empty() || seg == "." {
        return false;
    }
    if is_parent_segment(seg) {
        if stack.pop().is_none() {
            return true;
        }
        return stack.len() < base_depth;
    }
    stack.push(seg.to_string());
    false
}

fn is_parent_segment(seg: &str) -> bool {
    seg == ".." || seg.starts_with("..;")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathRoot {
    Relative,
    Posix,
    Drive(u8),
    UncOrDevice,
}

fn split_root_prefix(path: &str) -> (PathRoot, &str) {
    let bytes = path.as_bytes();
    if bytes.starts_with(b"\\\\?\\")
        || bytes.starts_with(b"\\\\.\\")
        || bytes.starts_with(b"\\\\")
        || bytes.starts_with(b"//")
    {
        return (PathRoot::UncOrDevice, path.get(2..).unwrap_or(""));
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = bytes[0].to_ascii_uppercase();
        return (PathRoot::Drive(drive), path.get(2..).unwrap_or(""));
    }
    if bytes.first() == Some(&b'/') || bytes.first() == Some(&b'\\') {
        return (PathRoot::Posix, path.get(1..).unwrap_or(""));
    }
    (PathRoot::Relative, path)
}

fn strip_root_len(path: &str) -> usize {
    let (_, rest) = split_root_prefix(path);
    path.len().saturating_sub(rest.len())
}

fn is_absolute_or_device_path(path: &str) -> bool {
    let (root, _) = split_root_prefix(path);
    root != PathRoot::Relative
}

fn is_windows_drive_or_unc_or_device(path: &str) -> bool {
    let (root, _) = split_root_prefix(path);
    matches!(root, PathRoot::Drive(_) | PathRoot::UncOrDevice)
}

fn parse_and_normalize_path(path: &str) -> (PathRoot, Vec<String>) {
    let (root, rest) = split_root_prefix(path);
    let mut stack = Vec::new();
    for seg in split_segments(rest) {
        apply_segment(&mut stack, seg);
    }
    (root, stack)
}

fn analyze_relative_escape(decoded_input: &str) -> (usize, Vec<String>) {
    let (_, rest) = split_root_prefix(decoded_input);
    let mut leading_pops = 0usize;
    let mut stack: Vec<String> = Vec::new();
    for seg in split_segments(rest) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if is_parent_segment(seg) {
            if stack.pop().is_none() {
                leading_pops += 1;
            }
        } else {
            stack.push(seg.to_string());
        }
    }
    (leading_pops, stack)
}

fn ends_with_segments_ci(haystack: &[String], suffix: &[String]) -> bool {
    if suffix.is_empty() || haystack.len() < suffix.len() {
        return false;
    }
    let start = haystack.len() - suffix.len();
    haystack[start..]
        .iter()
        .zip(suffix.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn split_segments(s: &str) -> impl Iterator<Item = &str> {
    s.split(['/', '\\']).filter(|seg| !seg.is_empty())
}

fn split_segments_preserve_leading_sep(s: &str) -> impl Iterator<Item = (bool, &str)> {
    let starts_with_sep = s.starts_with('/') || s.starts_with('\\');
    s.split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .enumerate()
        .map(move |(idx, seg)| (idx == 0 && !starts_with_sep, seg))
}

/// Iteratively decode URL-encoding layers, overlong UTF-8 sequences, and Unicode homoglyphs.
pub fn decode_path_layers(raw: &str) -> String {
    let mut cur = raw.to_string();
    for _ in 0..4 {
        let pre = replace_overlong_utf8_percent(&cur);
        let next = url_decode(&pre, false);
        if next == cur {
            break;
        }
        cur = next;
    }
    normalize_unicode_path_chars(&cur)
}

fn replace_overlong_utf8_percent(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'%' {
            if let Some((replacement, consumed)) = match_overlong_seq(raw.get(i..).unwrap_or("")) {
                out.push(replacement);
                i += consumed;
                continue;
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

fn match_overlong_seq(slice: &str) -> Option<(char, usize)> {
    let prefixes: &[(&str, char)] = &[
        ("%f0%80%80%af", '/'),
        ("%e0%80%af", '/'),
        ("%e0%80%ae", '.'),
        ("%e0%80%9c", '\\'),
        ("%c0%af", '/'),
        ("%c0%ae", '.'),
        ("%c1%9c", '\\'),
        ("%c0%5c", '\\'),
    ];
    for &(pat, ch) in prefixes {
        if slice.len() >= pat.len()
            && slice.is_char_boundary(pat.len())
            && slice[..pat.len()].eq_ignore_ascii_case(pat)
        {
            return Some((ch, pat.len()));
        }
    }
    None
}

fn normalize_unicode_path_chars(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{FF0E}' | '\u{2024}' | '\u{FE52}' => out.push('.'),
            '\u{FF0F}' | '\u{2215}' | '\u{2044}' => out.push('/'),
            '\u{FF3C}' | '\u{29F5}' | '\u{FE68}' => out.push('\\'),
            other => out.push(other),
        }
    }
    out
}
