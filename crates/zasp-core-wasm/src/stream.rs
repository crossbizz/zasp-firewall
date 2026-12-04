//! Streaming scanner handle exports for the `zasp-core-wasm` linear-memory ABI.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use zasp_core::{ScanDirection, StreamScanner};

use crate::{engines, read_utf8, set_result};

static NEXT_STREAM_HANDLE: AtomicU32 = AtomicU32::new(1);
static STREAMS: OnceLock<Mutex<BTreeMap<u32, StreamScanner>>> = OnceLock::new();

fn streams() -> &'static Mutex<BTreeMap<u32, StreamScanner>> {
    STREAMS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

const EMPTY_ALLOW_JSON: &[u8] = br#"{"output":"","action":"allow","redacted":false}"#;

/// Create a stateful `StreamScanner` from an existing `Engine` handle.
/// Returns a handle `>= 1`, or `0` if `engine_handle` is unknown.
#[no_mangle]
pub extern "C" fn zasp_stream_new(engine_handle: u32, dir_ptr: *const u8, dir_len: usize) -> u32 {
    let dir_str = read_utf8(dir_ptr, dir_len).unwrap_or("output");
    let direction = ScanDirection::parse(dir_str);

    let scanner = {
        let guard = match engines().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(engine) = guard.get(&engine_handle) else {
            return 0;
        };
        engine.new_stream_scanner(direction)
    };

    let handle = NEXT_STREAM_HANDLE.fetch_add(1, Ordering::Relaxed);
    let mut sguard = match streams().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    sguard.insert(handle, scanner);
    handle
}

/// Push a UTF-8 text chunk into a `StreamScanner` and store the JSON `StreamChunkResult`.
#[no_mangle]
pub extern "C" fn zasp_stream_push(
    stream_handle: u32,
    chunk_ptr: *const u8,
    chunk_len: usize,
) -> i32 {
    let Some(chunk) = read_utf8(chunk_ptr, chunk_len) else {
        let _ = set_result(EMPTY_ALLOW_JSON.to_vec());
        return -1;
    };
    let mut sguard = match streams().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(scanner) = sguard.get_mut(&stream_handle) else {
        let _ = set_result(EMPTY_ALLOW_JSON.to_vec());
        return -1;
    };
    let res = scanner.push_chunk(chunk);
    let json = serde_json::to_vec(&res).unwrap_or_else(|_| EMPTY_ALLOW_JSON.to_vec());
    let _ = set_result(json);
    0
}

/// Flush trailing held-back bytes at end-of-stream and store the JSON `StreamChunkResult`.
#[no_mangle]
pub extern "C" fn zasp_stream_finish(stream_handle: u32) -> i32 {
    let mut sguard = match streams().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(scanner) = sguard.get_mut(&stream_handle) else {
        let _ = set_result(EMPTY_ALLOW_JSON.to_vec());
        return -1;
    };
    let res = scanner.finish();
    let json = serde_json::to_vec(&res).unwrap_or_else(|_| EMPTY_ALLOW_JSON.to_vec());
    let _ = set_result(json);
    0
}

/// Destroy a `StreamScanner` handle.
#[no_mangle]
pub extern "C" fn zasp_stream_free(stream_handle: u32) -> i32 {
    let mut sguard = match streams().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if sguard.remove(&stream_handle).is_some() {
        0
    } else {
        -1
    }
}
