//! Pointer conversion, JSON parsing, and fail-open verdict serialization for `zasp-ffi`.

use serde_json::Value;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use zasp_core::{
    Action, Engine, McpToolRequest, ScanDirection, ScanTextRequest, ToolRiskClass, Verdict,
};

const ALLOW_JSON: &str = r#"{"action":"allow"}"#;

/// Run a closure across an FFI boundary, returning `fallback` on any panic.
pub(crate) fn ffi_guarded<T, F>(fallback: T, f: F) -> T
where
    F: FnOnce() -> T,
{
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// Convert a nullable C string pointer into an optional borrowed UTF-8 `&str`.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated C string that
/// remains valid for the lifetime of the returned `&str`.
pub(crate) unsafe fn c_str_opt<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

/// Convert a pointer + byte length pair into a borrowed UTF-8 `&str`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for `len` readable bytes.
pub(crate) unsafe fn c_bytes_utf8<'a>(ptr: *const c_char, len: usize) -> Option<&'a str> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    let bytes = slice::from_raw_parts(ptr.cast::<u8>(), len);
    std::str::from_utf8(bytes).ok()
}

/// Parse a JSON array of strings (e.g. `["1 OR 1=1"]`). Returns empty Vec on null/invalid JSON.
pub(crate) fn parse_string_array_json(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw else {
        return Vec::new();
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
}

/// Allocate a NUL-terminated C string on the heap (caller frees via `zasp_string_free`).
pub(crate) fn into_c_string(text: &str) -> *mut c_char {
    if let Ok(cstr) = CString::new(text) {
        return cstr.into_raw();
    }
    // Strip interior NULs if any appeared in text, preserving fail-open safety.
    let sanitized = text.replace('\0', "");
    CString::new(sanitized)
        .or_else(|_| CString::new(ALLOW_JSON))
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Return a heap-allocated `{"action":"allow"}` JSON C string.
pub(crate) fn allow_json_ptr() -> *mut c_char {
    into_c_string(ALLOW_JSON)
}

/// Serialize a `zasp_core::Verdict` into a compact JSON string matching Python/Node bindings.
pub(crate) fn verdict_to_json_ptr(verdict: &Verdict) -> *mut c_char {
    let action_str = match verdict.action {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Redact => "redact",
        Action::Block => "block",
    };
    let mut map = serde_json::Map::new();
    map.insert("action".to_string(), Value::String(action_str.to_string()));
    if let Some(rule_id) = &verdict.rule_id {
        map.insert("rule_id".to_string(), Value::String(rule_id.clone()));
    }
    if let Some(redacted) = &verdict.redacted_text {
        map.insert("redacted_text".to_string(), Value::String(redacted.clone()));
    }
    let json = Value::Object(map).to_string();
    into_c_string(&json)
}

/// Scan guardrail text via `Engine::scan_text`.
pub(crate) fn run_guardrails_scan(
    engine: &Engine,
    direction_raw: Option<&str>,
    text: &str,
) -> Verdict {
    let direction = match direction_raw
        .unwrap_or("input")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "output" => ScanDirection::Output,
        "tool_result" => ScanDirection::ToolResult,
        _ => ScanDirection::Input,
    };
    let req = ScanTextRequest {
        direction,
        text,
        sink_package: "ffi",
        sink_operation: "guardrails.scan",
        provider: None,
        model: None,
        agent_id: None,
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };
    engine.scan_text(&req)
}

/// Parse an MCP call JSON request and delegate authorization to `Engine::authorize_mcp_tool`.
pub(crate) fn run_mcp_call(engine: &Engine, request_json: &str) -> Verdict {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(request_json) else {
        return Verdict::allow();
    };
    let Some(server_identity) = obj.get("server_identity").and_then(Value::as_str) else {
        return Verdict::allow();
    };
    let Some(tool_name) = obj.get("tool_name").and_then(Value::as_str) else {
        return Verdict::allow();
    };
    let role = obj.get("role").and_then(Value::as_str);
    let tool_risk = obj
        .get("tool_risk")
        .and_then(Value::as_str)
        .and_then(ToolRiskClass::parse);
    let read_only_hint = obj.get("read_only_hint").and_then(Value::as_bool);
    let destructive_hint = obj.get("destructive_hint").and_then(Value::as_bool);
    let open_world_hint = obj.get("open_world_hint").and_then(Value::as_bool);
    let tool_description = obj.get("tool_description").and_then(Value::as_str);
    let arguments_text = obj.get("arguments_text").and_then(Value::as_str);
    let schema_descriptions: Vec<String> = obj
        .get("schema_descriptions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let req = McpToolRequest {
        server_identity,
        tool_name,
        role,
        tool_risk,
        read_only_hint,
        destructive_hint,
        open_world_hint,
        tool_description,
        schema_descriptions: &schema_descriptions,
        arguments_text,
        sink_package: "ffi",
        sink_operation: "mcp.tools.call",
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };
    engine.authorize_mcp_tool(&req)
}
