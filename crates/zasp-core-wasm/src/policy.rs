//! WebAssembly ABI exports for `zasp-firewall.toml` parsing, validation, and live reload.

use crate::{engines, read_utf8, set_result};
use zasp_core::RuleMode;

/// Parse, validate, and apply a `zasp-firewall.toml` document on an engine handle.
/// Returns `0` on success (new version in result buffer) or `-1` on error (error message in buffer).
#[no_mangle]
pub extern "C" fn zasp_engine_apply_policy_toml(
    handle: u32,
    toml_ptr: *const u8,
    toml_len: usize,
    fallback_ptr: *const u8,
    fallback_len: usize,
) -> i32 {
    let Some(raw_toml) = read_utf8(toml_ptr, toml_len) else {
        let _ = set_result(b"invalid UTF-8 policy TOML".to_vec());
        return -1;
    };
    let fallback_mode = if fallback_len == 0 {
        None
    } else {
        match read_utf8(fallback_ptr, fallback_len) {
            Some(s) if !s.trim().is_empty() => match RuleMode::parse(s) {
                Some(m) => Some(m),
                None => {
                    let _ = set_result(format!("invalid fallback mode '{s}'").into_bytes());
                    return -1;
                }
            },
            _ => None,
        }
    };

    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(b"unknown engine handle".to_vec());
        return -1;
    };
    match engine.apply_policy_toml_with_fallback(raw_toml, fallback_mode) {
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

/// Write the engine's active compiled `config.v1` JSON to the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_config_json(handle: u32) -> i32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(b"{}".to_vec());
        return -1;
    };
    let _ = set_result(engine.config_json().into_bytes());
    0
}

/// Validate a `zasp-firewall.toml` document without mutating any engine.
/// Returns `0` on success (normalized config JSON in result buffer) or `-1` on error.
#[no_mangle]
pub extern "C" fn zasp_validate_policy_toml(toml_ptr: *const u8, toml_len: usize) -> i32 {
    let Some(raw_toml) = read_utf8(toml_ptr, toml_len) else {
        let _ = set_result(b"invalid UTF-8 policy TOML".to_vec());
        return -1;
    };
    match zasp_core::validate_policy_toml(raw_toml) {
        Ok(json) => {
            let _ = set_result(json.into_bytes());
            0
        }
        Err(err) => {
            let _ = set_result(err.to_string().into_bytes());
            -1
        }
    }
}

/// Strictly validate and apply a remote `zasp.firewall.config/v1` JSON document.
/// Returns `0` on success (new version in result buffer) or `-1` on error.
#[no_mangle]
pub extern "C" fn zasp_engine_apply_remote_config_json(
    handle: u32,
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    let Some(raw_json) = read_utf8(json_ptr, json_len) else {
        let _ = set_result(b"invalid UTF-8 remote config JSON".to_vec());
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
    match engine.apply_remote_config_json(raw_json) {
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

/// Strictly validate a remote `zasp.firewall.config/v1` JSON document without mutating state.
#[no_mangle]
pub extern "C" fn zasp_validate_remote_config_json(json_ptr: *const u8, json_len: usize) -> i32 {
    let Some(raw_json) = read_utf8(json_ptr, json_len) else {
        let _ = set_result(b"invalid UTF-8 remote config JSON".to_vec());
        return -1;
    };
    match zasp_core::validate_remote_config_json(raw_json) {
        Ok(json) => {
            let _ = set_result(json.into_bytes());
            0
        }
        Err(err) => {
            let _ = set_result(err.to_string().into_bytes());
            -1
        }
    }
}
