//! UTF-8 incremental byte decoding and safe holdback cutoff helpers for `StreamScanner`.

/// Maximum extra walkback to avoid cutting inside a single continuous token (e.g. long JWT).
const MAX_TOKEN_WALKBACK_BYTES: usize = 512;
/// Maximum holdback for an unclosed `-----BEGIN ... PRIVATE KEY-----` block.
const MAX_PEM_HOLDBACK_BYTES: usize = 8192;

/// Decode arbitrary bytes into valid UTF-8, preserving incomplete trailing codepoints in `pending`.
pub(crate) fn decode_utf8_chunk(pending: &mut Vec<u8>, bytes: &[u8]) -> String {
    let mut combined = Vec::with_capacity(pending.len() + bytes.len());
    combined.extend_from_slice(pending);
    combined.extend_from_slice(bytes);
    pending.clear();

    let mut decoded = String::with_capacity(combined.len());
    let mut idx = 0usize;
    while idx < combined.len() {
        let Some(rest) = combined.get(idx..) else {
            break;
        };
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                decoded.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if let Some(prefix_bytes) = rest.get(..valid_len) {
                    if let Ok(valid) = std::str::from_utf8(prefix_bytes) {
                        decoded.push_str(valid);
                    }
                }
                idx += valid_len;
                match err.error_len() {
                    Some(bad_len) => {
                        decoded.push('\u{FFFD}');
                        idx += bad_len;
                    }
                    None => {
                        if let Some(tail) = combined.get(idx..) {
                            pending.extend_from_slice(tail);
                        }
                        break;
                    }
                }
            }
        }
    }
    decoded
}

/// Compute a UTF-8-, PEM-, and token-boundary-safe emit cutoff inside `buffer`.
pub(crate) fn compute_safe_cutoff(buffer: &str, holdback_bytes: usize) -> usize {
    let mut target = buffer.len().saturating_sub(holdback_bytes);
    while target > 0 && !buffer.is_char_boundary(target) {
        target -= 1;
    }

    // Hold back from an unclosed PEM `-----BEGIN ` marker so multi-line private keys stay intact.
    if let Some(begin_pos) = buffer.rfind("-----BEGIN ") {
        let tail = buffer.get(begin_pos..).unwrap_or("");
        if !tail.contains("-----END ")
            && buffer.len().saturating_sub(begin_pos) < MAX_PEM_HOLDBACK_BYTES
        {
            target = target.min(begin_pos);
        }
    }

    // Walk back out of any active non-whitespace token straddling `target` (bounded).
    if target > 0 && target < buffer.len() {
        let bytes = buffer.as_bytes();
        let prev_is_ws = bytes
            .get(target - 1)
            .map_or(true, |b| b.is_ascii_whitespace());
        let next_is_ws = bytes.get(target).map_or(true, |b| b.is_ascii_whitespace());
        if !prev_is_ws && !next_is_ws {
            let floor = target.saturating_sub(MAX_TOKEN_WALKBACK_BYTES);
            let mut probe = target;
            while probe > floor {
                if bytes
                    .get(probe - 1)
                    .is_some_and(|b| b.is_ascii_whitespace())
                {
                    break;
                }
                probe -= 1;
            }
            while probe > 0 && !buffer.is_char_boundary(probe) {
                probe -= 1;
            }
            if probe > floor || (probe == 0 && target <= MAX_TOKEN_WALKBACK_BYTES) {
                target = probe;
            }
        }
    }
    target
}
