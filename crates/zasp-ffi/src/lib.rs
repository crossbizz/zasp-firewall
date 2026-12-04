//! Thin C ABI bindings for `zasp-core`.
//!
//! Zero detection logic lives here: every exported symbol performs pointer validation,
//! catches panics so unwinding never crosses FFI, delegates directly to `zasp_core::Engine`,
//! and fails open cleanly on any invalid input.

mod convert;

use convert::{
    allow_json_ptr, c_bytes_utf8, c_str_opt, ffi_guarded, parse_string_array_json,
    run_guardrails_scan, run_mcp_call, verdict_to_json_ptr,
};
use std::ffi::{c_char, CString};
use std::sync::OnceLock;
use zasp_core::{Engine, SinkKind};

/// Opaque handle representing a thread-safe `zasp-core` detection engine.
pub struct ZaspEngine {
    inner: Engine,
}

static VERSION_CSTR: OnceLock<CString> = OnceLock::new();

/// Return the static NUL-terminated semantic version string of `zasp-core`.
///
/// The returned pointer is statically owned and must NOT be passed to `zasp_string_free`.
#[no_mangle]
pub extern "C" fn zasp_version() -> *const c_char {
    ffi_guarded(c"0.0.0".as_ptr(), || {
        let cstr = VERSION_CSTR.get_or_init(|| {
            CString::new(zasp_core::core_version()).unwrap_or_else(|_| c"0.1.0".to_owned())
        });
        cstr.as_ptr()
    })
}

/// Allocate a new `ZaspEngine` configured with secure built-in defaults.
#[no_mangle]
pub extern "C" fn zasp_engine_new() -> *mut ZaspEngine {
    ffi_guarded(std::ptr::null_mut(), || {
        Box::into_raw(Box::new(ZaspEngine {
            inner: Engine::new(),
        }))
    })
}

/// Free a `ZaspEngine` previously allocated by `zasp_engine_new`. Safe to call with NULL.
///
/// # Safety
/// `engine` must either be NULL or a valid pointer returned by `zasp_engine_new` that has not
/// already been freed.
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_free(engine: *mut ZaspEngine) {
    ffi_guarded((), || {
        if !engine.is_null() {
            drop(Box::from_raw(engine));
        }
    });
}

/// Parse, validate, and atomically apply a `zasp-firewall.toml` policy document.
/// Returns `0` on success or `-1` on error (preserving the previous active policy).
///
/// # Safety
/// `engine` must be NULL or a valid `ZaspEngine` pointer; `toml_utf8` must be NULL or valid
/// for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_apply_policy_toml(
    engine: *mut ZaspEngine,
    toml_utf8: *const c_char,
    len: usize,
) -> i32 {
    ffi_guarded(-1, || {
        let Some(eng) = engine.as_ref() else {
            return -1;
        };
        let Some(raw_toml) = c_bytes_utf8(toml_utf8, len) else {
            return -1;
        };
        match eng.inner.apply_policy_toml(raw_toml) {
            Ok(_) => 0,
            Err(_) => -1,
        }
    })
}

/// Strictly validate and atomically apply a remote `zasp.firewall.config/v1` JSON document.
/// Returns `0` on success or `-1` on error (preserving the previous active policy).
///
/// # Safety
/// `engine` must be NULL or a valid `ZaspEngine` pointer; `json_utf8` must be NULL or valid
/// for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_apply_remote_config_json(
    engine: *mut ZaspEngine,
    json_utf8: *const c_char,
    len: usize,
) -> i32 {
    ffi_guarded(-1, || {
        let Some(eng) = engine.as_ref() else {
            return -1;
        };
        let Some(raw_json) = c_bytes_utf8(json_utf8, len) else {
            return -1;
        };
        match eng.inner.apply_remote_config_json(raw_json) {
            Ok(_) => 0,
            Err(_) => -1,
        }
    })
}

/// Evaluate a SQL query against user inputs (`inputs_json` is a JSON array of strings).
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_check_sql(
    engine: *const ZaspEngine,
    dialect: *const c_char,
    sql: *const c_char,
    inputs_json: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(query) = c_str_opt(sql) else {
            return allow_json_ptr();
        };
        let dialect_opt = c_str_opt(dialect).filter(|s| !s.trim().is_empty());
        let inputs = parse_string_array_json(c_str_opt(inputs_json));
        let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let verdict = eng.inner.check(&refs, SinkKind::Sql, dialect_opt, query);
        verdict_to_json_ptr(&verdict)
    })
}

/// Evaluate a shell command string against user inputs (`inputs_json` is a JSON array of strings).
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_check_shell(
    engine: *const ZaspEngine,
    command: *const c_char,
    inputs_json: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(cmd) = c_str_opt(command) else {
            return allow_json_ptr();
        };
        let inputs = parse_string_array_json(c_str_opt(inputs_json));
        let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let verdict = eng.inner.check(&refs, SinkKind::Shell, None, cmd);
        verdict_to_json_ptr(&verdict)
    })
}

/// Evaluate a filesystem path against user inputs (`inputs_json` is a JSON array of strings).
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_check_path(
    engine: *const ZaspEngine,
    path: *const c_char,
    inputs_json: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(target) = c_str_opt(path) else {
            return allow_json_ptr();
        };
        let inputs = parse_string_array_json(c_str_opt(inputs_json));
        let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let verdict = eng.inner.check(&refs, SinkKind::Path, None, target);
        verdict_to_json_ptr(&verdict)
    })
}

/// Evaluate an outbound URL and optional resolved IPs JSON array against user inputs.
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_check_ssrf(
    engine: *const ZaspEngine,
    url: *const c_char,
    inputs_json: *const c_char,
    resolved_ips_json: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(target_url) = c_str_opt(url) else {
            return allow_json_ptr();
        };
        let inputs = parse_string_array_json(c_str_opt(inputs_json));
        let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let resolved_ips = parse_string_array_json(c_str_opt(resolved_ips_json));
        let verdict = eng.inner.check_ssrf(&refs, None, target_url, &resolved_ips);
        verdict_to_json_ptr(&verdict)
    })
}

/// Scan AI text (`direction`: `"input"`, `"output"`, or `"tool_result"`) via `zasp-core` guardrails.
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_scan_guardrails(
    engine: *const ZaspEngine,
    direction: *const c_char,
    text: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(payload) = c_str_opt(text) else {
            return allow_json_ptr();
        };
        let verdict = run_guardrails_scan(&eng.inner, c_str_opt(direction), payload);
        verdict_to_json_ptr(&verdict)
    })
}

/// Authorize an MCP tool call given a UTF-8 JSON object describing the tool invocation.
///
/// Caller must free the returned string with `zasp_string_free`.
///
/// # Safety
/// All non-null pointers must point to valid NUL-terminated UTF-8 strings (or valid `ZaspEngine`).
#[no_mangle]
pub unsafe extern "C" fn zasp_engine_check_mcp_call(
    engine: *const ZaspEngine,
    request_json: *const c_char,
) -> *mut c_char {
    ffi_guarded(allow_json_ptr(), || {
        let Some(eng) = engine.as_ref() else {
            return allow_json_ptr();
        };
        let Some(raw_req) = c_str_opt(request_json) else {
            return allow_json_ptr();
        };
        let verdict = run_mcp_call(&eng.inner, raw_req);
        verdict_to_json_ptr(&verdict)
    })
}

/// Free a heap-allocated string returned by any `zasp_engine_*` function. Safe to call with NULL.
///
/// # Safety
/// `ptr` must either be NULL or a pointer previously returned by this library that has not
/// already been freed.
#[no_mangle]
pub unsafe extern "C" fn zasp_string_free(ptr: *mut c_char) {
    ffi_guarded((), || {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    });
}
