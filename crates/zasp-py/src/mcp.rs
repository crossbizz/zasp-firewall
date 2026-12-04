//! Thin PyO3 JSON marshaling helpers for MCP governance calls (zero detection logic).

use pyo3::exceptions::PyValueError;
use pyo3::PyResult;
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{Engine, McpToolListItem, McpToolListRequest, McpToolRequest, ToolRiskClass};

#[derive(Debug, Deserialize)]
pub(crate) struct WireMcpToolRequest {
    pub server_identity: String,
    pub tool_name: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub tool_risk: Option<ToolRiskClass>,
    #[serde(default)]
    pub read_only_hint: Option<bool>,
    #[serde(default)]
    pub destructive_hint: Option<bool>,
    #[serde(default)]
    pub open_world_hint: Option<bool>,
    #[serde(default)]
    pub tool_description: Option<String>,
    #[serde(default)]
    pub schema_descriptions: Vec<String>,
    #[serde(default)]
    pub arguments_text: Option<String>,
    #[serde(default)]
    pub sink_package: Option<String>,
    #[serde(default)]
    pub sink_operation: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub request: Option<RequestInfo>,
    #[serde(default)]
    pub actor: Option<ActorInfo>,
    #[serde(default)]
    pub event_id: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct WireMcpToolListRequest {
    pub server_identity: String,
    #[serde(default)]
    pub tools: Vec<McpToolListItem>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub sink_package: Option<String>,
    #[serde(default)]
    pub sink_operation: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub request: Option<RequestInfo>,
    #[serde(default)]
    pub actor: Option<ActorInfo>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

pub(crate) fn authorize_mcp_tool_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireMcpToolRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid MCP tool request JSON: {err}")))?;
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
    Ok(serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string()))
}

pub(crate) fn evaluate_mcp_tool_list_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireMcpToolListRequest = serde_json::from_str(request_json).map_err(|err| {
        PyValueError::new_err(format!("invalid MCP tool list request JSON: {err}"))
    })?;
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
    Ok(serde_json::to_string(&outcome).unwrap_or_else(|_| {
        r#"{"allowed_names":[],"removed_names":[],"decisions":[]}"#.to_string()
    }))
}
