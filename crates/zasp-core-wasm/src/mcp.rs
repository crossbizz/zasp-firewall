//! WebAssembly ABI exports for MCP tool authorization and `tools/list` filtering.
//!
//! Type conversion only; zero detection logic lives here.

use crate::{engines, read_utf8, set_result};
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{McpToolListItem, McpToolListRequest, McpToolRequest, ToolRiskClass};

#[derive(Debug, Deserialize)]
struct WireMcpToolRequest {
    server_identity: String,
    tool_name: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    tool_risk: Option<ToolRiskClass>,
    #[serde(default)]
    read_only_hint: Option<bool>,
    #[serde(default)]
    destructive_hint: Option<bool>,
    #[serde(default)]
    open_world_hint: Option<bool>,
    #[serde(default)]
    tool_description: Option<String>,
    #[serde(default)]
    schema_descriptions: Vec<String>,
    #[serde(default)]
    arguments_text: Option<String>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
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

#[derive(Debug, Deserialize)]
struct WireMcpToolListRequest {
    server_identity: String,
    #[serde(default)]
    tools: Vec<McpToolListItem>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    timestamp: Option<String>,
}

/// Evaluate a JSON-encoded MCP tool authorization request and store the JSON `Verdict`.
#[no_mangle]
pub extern "C" fn zasp_engine_authorize_mcp_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireMcpToolRequest>(raw) else {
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

    let req = McpToolRequest {
        server_identity: &wire.server_identity,
        tool_name: &wire.tool_name,
        role: wire.role.as_deref(),
        tool_risk: wire.tool_risk,
        read_only_hint: wire.read_only_hint,
        destructive_hint: wire.destructive_hint,
        open_world_hint: wire.open_world_hint,
        tool_description: wire.tool_description.as_deref(),
        schema_descriptions: &wire.schema_descriptions,
        arguments_text: wire.arguments_text.as_deref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("mcp"),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("call_tool"),
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.as_deref(),
        timestamp: wire.timestamp.as_deref(),
    };
    let verdict = engine.authorize_mcp_tool(&req);
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    0
}

/// Evaluate a JSON-encoded MCP `tools/list` filtering request and store the JSON outcome.
#[no_mangle]
pub extern "C" fn zasp_engine_eval_mcp_list_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"allowed_names":[],"removed_names":[],"decisions":[]}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireMcpToolListRequest>(raw) else {
        let _ = set_result(br#"{"allowed_names":[],"removed_names":[],"decisions":[]}"#.to_vec());
        return -1;
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(br#"{"allowed_names":[],"removed_names":[],"decisions":[]}"#.to_vec());
        return -1;
    };

    let req = McpToolListRequest {
        server_identity: &wire.server_identity,
        tools: &wire.tools,
        role: wire.role.as_deref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("mcp"),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("list_tools"),
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        timestamp: wire.timestamp.as_deref(),
    };
    let outcome = engine.evaluate_mcp_tool_list(&req);
    let json = serde_json::to_vec(&outcome)
        .unwrap_or_else(|_| br#"{"allowed_names":[],"removed_names":[],"decisions":[]}"#.to_vec());
    let _ = set_result(json);
    0
}
