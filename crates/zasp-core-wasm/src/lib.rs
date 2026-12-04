//! Self-contained WebAssembly linear-memory ABI for `zasp-core`.
//!
//! Type conversion and handle management ONLY; zero detection logic lives here.

mod fast_bin;
mod ingress;
mod mcp;
mod ml;
mod policy;
mod stream;
mod tenant_idor;
pub use fast_bin::zasp_engine_quick_allow_bin;
pub use mcp::{zasp_engine_authorize_mcp_json, zasp_engine_eval_mcp_list_json};
pub use ml::zasp_engine_eval_ml_score_json;
pub use policy::{
    zasp_engine_apply_policy_toml, zasp_engine_config_json, zasp_validate_policy_toml,
};
pub use stream::{zasp_stream_finish, zasp_stream_free, zasp_stream_new, zasp_stream_push};

use serde::Deserialize;
use std::collections::BTreeMap;
use std::slice;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{
    CheckRequest, Config, Engine, InputSet, InputSource, ScanDirection, ScanTextRequest, SinkKind,
    Verdict,
};

static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);
static ENGINES: OnceLock<Mutex<BTreeMap<u32, Engine>>> = OnceLock::new();
static LAST_RESULT: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

pub(crate) fn engines() -> &'static Mutex<BTreeMap<u32, Engine>> {
    ENGINES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn last_result() -> &'static Mutex<Vec<u8>> {
    LAST_RESULT.get_or_init(|| Mutex::new(Vec::new()))
}

pub(crate) fn set_result(bytes: Vec<u8>) -> i32 {
    let len = bytes.len() as i32;
    let mut guard = match last_result().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    *guard = bytes;
    len
}

pub(crate) fn read_utf8<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    if len == 0 {
        return Some("");
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller (WASM host) allocated `ptr..ptr+len` via `zasp_alloc` in linear memory.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok()
}

#[derive(Debug, Deserialize)]
struct WireInput {
    source: String,
    path: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct WireCheckRequest {
    #[serde(default)]
    inputs: Vec<WireInput>,
    #[serde(default)]
    raw_inputs: Vec<String>,
    sink_kind: String,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
    #[serde(default)]
    dialect: Option<String>,
    payload: String,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    resolved_ip: Option<String>,
    #[serde(default)]
    resolved_ips: Option<Vec<String>>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

/// Allocate `len` bytes in WASM linear memory for host-to-guest UTF-8 buffers.
#[no_mangle]
pub extern "C" fn zasp_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer previously allocated by `zasp_alloc`.
///
/// # Safety
/// `ptr` must have been returned by `zasp_alloc(len)` and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn zasp_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let _ = Vec::from_raw_parts(ptr, 0, len.max(1));
}

/// Pointer to the latest UTF-8 result written by a `zasp_*` call.
#[no_mangle]
pub extern "C" fn zasp_result_ptr() -> *const u8 {
    let guard = match last_result().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.as_ptr()
}

/// Byte length of the latest UTF-8 result written by a `zasp_*` call.
#[no_mangle]
pub extern "C" fn zasp_result_len() -> usize {
    let guard = match last_result().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.len()
}

/// Write `zasp-core` semantic version to the result buffer and return its byte length.
#[no_mangle]
pub extern "C" fn zasp_core_version() -> i32 {
    set_result(zasp_core::core_version().as_bytes().to_vec())
}

/// Create a new `Engine` instance. Pass `cfg_len == 0` for built-in defaults.
/// Returns a handle `>= 1`, or `0` if configuration JSON is invalid.
#[no_mangle]
pub extern "C" fn zasp_engine_new(cfg_ptr: *const u8, cfg_len: usize) -> u32 {
    let engine = if cfg_len == 0 {
        Engine::new()
    } else {
        let Some(raw) = read_utf8(cfg_ptr, cfg_len) else {
            let _ = set_result(b"invalid UTF-8 config".to_vec());
            return 0;
        };
        match Config::from_json(raw) {
            Ok(cfg) => Engine::with_config(cfg),
            Err(err) => {
                let _ = set_result(err.to_string().into_bytes());
                return 0;
            }
        }
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let mut guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.insert(handle, engine);
    handle
}

/// Destroy an `Engine` instance handle.
#[no_mangle]
pub extern "C" fn zasp_engine_free(handle: u32) -> i32 {
    let mut guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if guard.remove(&handle).is_some() {
        0
    } else {
        -1
    }
}

/// Swap configuration JSON on an existing engine. Returns `0` on success, `-1` on error.
#[no_mangle]
pub extern "C" fn zasp_engine_swap_config(handle: u32, cfg_ptr: *const u8, cfg_len: usize) -> i32 {
    let Some(raw) = read_utf8(cfg_ptr, cfg_len) else {
        let _ = set_result(b"invalid UTF-8 config".to_vec());
        return -1;
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(b"unknown engine handle".to_vec());
        return -1;
    };
    match engine.swap_config_json(raw) {
        Ok(version) => {
            let _ = set_result(version.to_string().into_bytes());
            0
        }
        Err(err) => {
            let _ = set_result(err.to_string().into_bytes());
            -1
        }
    }
}

fn eval_check_json(handle: u32, req_ptr: *const u8, req_len: usize) -> Result<Verdict, i32> {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        return Err(-1);
    };
    let Ok(wire) = serde_json::from_str::<WireCheckRequest>(raw) else {
        return Err(-1);
    };
    let Some(kind) = SinkKind::parse(&wire.sink_kind) else {
        return Ok(Verdict::allow());
    };

    let mut input_set = InputSet::new();
    for item in wire.inputs {
        input_set.add(
            InputSource::parse_lossy(&item.source),
            item.path,
            item.value,
        );
    }
    for (idx, val) in wire.raw_inputs.into_iter().enumerate() {
        input_set.add(InputSource::Unknown, format!("input[{idx}]"), val);
    }

    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return Err(-1);
    };

    let mut merged_ips: Vec<String> = wire.resolved_ips.unwrap_or_default();
    if let Some(single_ip) = wire.resolved_ip {
        if !single_ip.is_empty() && !merged_ips.contains(&single_ip) {
            merged_ips.push(single_ip);
        }
    }

    let req = CheckRequest {
        inputs: &input_set,
        sink_kind: kind,
        sink_package: wire.sink_package.as_deref().unwrap_or(kind.as_str()),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("execute"),
        dialect: wire.dialect.as_deref(),
        payload: &wire.payload,
        argv: wire.argv.as_deref(),
        resolved_ips: if merged_ips.is_empty() {
            None
        } else {
            Some(merged_ips.as_slice())
        },
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.as_deref(),
        timestamp: wire.timestamp.as_deref(),
    };
    Ok(engine.check_request(&req))
}

/// Evaluate a JSON-encoded `WireCheckRequest` and store the JSON `Verdict` in the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_check_json(handle: u32, req_ptr: *const u8, req_len: usize) -> i32 {
    match eval_check_json(handle, req_ptr, req_len) {
        Ok(verdict) => {
            let json =
                serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
            let _ = set_result(json);
            0
        }
        Err(code) => {
            let _ = set_result(br#"{"action":"allow"}"#.to_vec());
            code
        }
    }
}

/// Fast-path sink check returning `0` on `Allow` (skipping result JSON serialization), `1` when
/// a non-allow verdict JSON was stored in the result buffer, or `-1` on decode/handle error.
#[no_mangle]
pub extern "C" fn zasp_engine_check_json_fast(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    match eval_check_json(handle, req_ptr, req_len) {
        Ok(verdict) => {
            if verdict.action == zasp_core::Action::Allow {
                return 0;
            }
            let json =
                serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
            let _ = set_result(json);
            1
        }
        Err(code) => code,
    }
}

#[derive(Debug, Deserialize)]
struct WireScanTextRequest {
    #[serde(default)]
    direction: Option<String>,
    text: String,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

/// Evaluate a JSON-encoded `WireScanTextRequest` against all 11 guardrail rules.
#[no_mangle]
pub extern "C" fn zasp_engine_scan_text_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireScanTextRequest>(raw) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let req = ScanTextRequest {
        direction: ScanDirection::parse(wire.direction.as_deref().unwrap_or("input")),
        text: &wire.text,
        sink_package: wire.sink_package.as_deref().unwrap_or("llm"),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("scan_text"),
        provider: wire.provider.as_deref(),
        model: wire.model.as_deref(),
        agent_id: wire.agent_id.as_deref(),
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.as_deref(),
        timestamp: wire.timestamp.as_deref(),
    };
    let verdict: Verdict = engine.scan_text(&req);
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    0
}

/// Drain up to `max_events` into a JSON `events.v1` batch stored in the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_drain_batch_json(
    handle: u32,
    inst_ptr: *const u8,
    inst_len: usize,
    max_events: usize,
) -> i32 {
    let instance_id = read_utf8(inst_ptr, inst_len).unwrap_or("unknown");
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(
            br#"{"schema":"zasp.firewall.events/v1","instance_id":"","events":[]}"#.to_vec(),
        );
        return -1;
    };
    let batch = engine.drain_event_batch(instance_id, max_events);
    let json = serde_json::to_vec(&batch).unwrap_or_else(|_| {
        br#"{"schema":"zasp.firewall.events/v1","instance_id":"","events":[]}"#.to_vec()
    });
    let _ = set_result(json);
    0
}

#[no_mangle]
pub extern "C" fn zasp_engine_buffered_events(handle: u32) -> u32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard
        .get(&handle)
        .map(|e| e.buffered_events() as u32)
        .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn zasp_engine_dropped_events(handle: u32) -> u32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard
        .get(&handle)
        .map(|e| e.dropped_events() as u32)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_last_string() -> String {
        let ptr = zasp_result_ptr();
        let len = zasp_result_len();
        read_utf8(ptr, len).unwrap_or("").to_string()
    }

    #[test]
    fn wasm_abi_checks_sqli_and_drains_events() {
        assert!(zasp_core_version() > 0);
        assert_eq!(read_last_string(), zasp_core::core_version());

        let handle = zasp_engine_new(std::ptr::null(), 0);
        assert!(handle >= 1);

        let req = r#"{
            "raw_inputs": ["' OR '1'='1"],
            "sink_kind": "sql",
            "sink_package": "pg",
            "sink_operation": "client.query",
            "dialect": "postgres",
            "payload": "SELECT * FROM users WHERE username = '' OR '1'='1'"
        }"#;
        let rc = zasp_engine_check_json(handle, req.as_ptr(), req.len());
        assert_eq!(rc, 0);
        let verdict = read_last_string();
        assert!(verdict.contains(r#""action":"block""#));
        assert!(verdict.contains(r#""rule_id":"sql_injection""#));
        assert_eq!(zasp_engine_buffered_events(handle), 1);

        let inst = "inst-wasm-test";
        assert_eq!(
            zasp_engine_drain_batch_json(handle, inst.as_ptr(), inst.len(), 10),
            0
        );
        let batch = read_last_string();
        assert!(batch.contains(r#""schema":"zasp.firewall.events/v1""#));
        assert!(batch.contains(r#""rule_id":"sql_injection""#));
        assert_eq!(zasp_engine_buffered_events(handle), 0);

        assert_eq!(zasp_engine_free(handle), 0);
    }
}
