//! Zero-JSON binary linear-memory fast-path ABI for classic sink allow checks.
//!
//! Pure type conversion ONLY — delegates 100% of detection to `zasp_core::Engine`.

use crate::engines;
use std::slice;
use zasp_core::{InputSet, InputSource, SinkKind};

fn read_u16_le(bytes: &[u8], off: &mut usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: [u8; 2] = bytes.get(*off..end)?.try_into().ok()?;
    *off = end;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: &mut usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(*off..end)?.try_into().ok()?;
    *off = end;
    Some(u32::from_le_bytes(arr))
}

fn read_str<'a>(bytes: &'a [u8], off: &mut usize, len: usize) -> Option<&'a str> {
    let end = off.checked_add(len)?;
    let slice = bytes.get(*off..end)?;
    *off = end;
    std::str::from_utf8(slice).ok()
}

fn read_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: Caller (WASM host) owns `ptr..ptr+len` inside WASM linear memory.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Binary fast check for classic sinks (`sql=1`, `shell=2`, `path=3`, `ssrf=4`).
///
/// Buffer layout (little-endian):
/// `[kind: u8][dialect_len: u16][payload_len: u32][num_inputs: u16]`
/// `[dialect_utf8][payload_utf8][(input_len: u32, input_utf8)...]`
///
/// Returns `0` on `Allow`, `1` when a detection fired (caller must run full JSON check for
/// policy overrides and event recording), or `-1` on malformed input/unknown handle.
#[no_mangle]
pub extern "C" fn zasp_engine_quick_allow_bin(
    handle: u32,
    buf_ptr: *const u8,
    buf_len: usize,
) -> i32 {
    let Some(bytes) = read_bytes(buf_ptr, buf_len) else {
        return -1;
    };
    if bytes.len() < 9 {
        return -1;
    }
    let sink_kind = match bytes[0] {
        1 => SinkKind::Sql,
        2 => SinkKind::Shell,
        3 => SinkKind::Path,
        4 => SinkKind::Ssrf,
        5 => SinkKind::Ingress,
        _ => return -1,
    };

    let mut off = 1usize;
    let Some(dialect_len) = read_u16_le(bytes, &mut off).map(usize::from) else {
        return -1;
    };
    let Some(payload_len) = read_u32_le(bytes, &mut off).map(|v| v as usize) else {
        return -1;
    };
    let Some(num_inputs) = read_u16_le(bytes, &mut off).map(usize::from) else {
        return -1;
    };
    let Some(dialect_raw) = read_str(bytes, &mut off, dialect_len) else {
        return -1;
    };
    let Some(payload) = read_str(bytes, &mut off, payload_len) else {
        return -1;
    };

    if num_inputs == 0 || payload.is_empty() {
        return 0;
    }

    let mut input_set = InputSet::new();
    for _ in 0..num_inputs {
        let Some(ilen) = read_u32_le(bytes, &mut off).map(|v| v as usize) else {
            return -1;
        };
        let Some(val) = read_str(bytes, &mut off, ilen) else {
            return -1;
        };
        input_set.add(InputSource::Unknown, "", val);
    }

    let dialect = if dialect_raw.is_empty() {
        None
    } else {
        Some(dialect_raw)
    };

    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return -1;
    };

    if engine.has_classic_detection(&input_set, sink_kind, dialect, payload) {
        1
    } else {
        0
    }
}

/// Zero-allocation ingress prototype pollution pre-check over raw payload bytes.
/// `dialect_code`: `1` = json, `2` = query, `3` = form, `0` = unspecified.
/// Returns `0` when guaranteed `Allow`, `1` when full detection check is needed, `-1` on error.
#[no_mangle]
pub extern "C" fn zasp_engine_quick_ingress_pp(
    handle: u32,
    dialect_code: u32,
    buf_ptr: *const u8,
    buf_len: usize,
) -> i32 {
    if buf_len == 0 {
        return 0;
    }
    let Some(bytes) = read_bytes(buf_ptr, buf_len) else {
        return -1;
    };
    let dialect = match dialect_code {
        1 => Some("json"),
        2 => Some("query"),
        3 => Some("form"),
        _ => None,
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return -1;
    };
    if engine.quick_may_pollute_prototype(dialect, bytes) {
        1
    } else {
        0
    }
}
