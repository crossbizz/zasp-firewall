//! MCP governance subsystem: registry status, unapproved-server policy, tool risk classes,
//! per-role allow/deny enforcement, tool description poisoning scan, and argument scanning.

mod engine_ext;
pub mod evaluator;
pub mod poisoning;
pub mod policy;
pub mod risk;

pub use evaluator::{evaluate_mcp_tool, McpEvaluationOutcome};
pub use poisoning::{is_description_poisoned, scan_tool_descriptions};
pub use policy::{
    glob_match, matches_tool_pattern, McpConfig, RegistryEntry, RegistryStatus, RolePolicy,
    ToolRiskClass, UnapprovedServerPolicy,
};
pub use risk::classify_tool_risk;

use crate::event::{ActorInfo, RequestInfo};
use crate::verdict::Verdict;
use serde::{Deserialize, Serialize};

pub const RULE_MCP_SERVER_BLOCKED: &str = "mcp.server_blocked";
pub const RULE_MCP_SERVER_UNAPPROVED: &str = "mcp.server_unapproved";
pub const RULE_MCP_TOOL_RISK_DENIED: &str = "mcp.tool_risk_denied";
pub const RULE_MCP_TOOL_ROLE_DENIED: &str = "mcp.tool_role_denied";
pub const RULE_MCP_TOOL_DESCRIPTION_POISONED: &str = "mcp.tool_description_poisoned";

/// All canonical MCP governance rule identifiers.
pub const ALL_MCP_RULES: [&str; 5] = [
    RULE_MCP_SERVER_BLOCKED,
    RULE_MCP_SERVER_UNAPPROVED,
    RULE_MCP_TOOL_RISK_DENIED,
    RULE_MCP_TOOL_ROLE_DENIED,
    RULE_MCP_TOOL_DESCRIPTION_POISONED,
];

/// Contextual MCP tool authorization request passed into `Engine::authorize_mcp_tool`.
#[derive(Debug, Clone)]
pub struct McpToolRequest<'a> {
    pub server_identity: &'a str,
    pub tool_name: &'a str,
    pub role: Option<&'a str>,
    pub tool_risk: Option<ToolRiskClass>,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    pub open_world_hint: Option<bool>,
    pub tool_description: Option<&'a str>,
    pub schema_descriptions: &'a [String],
    pub arguments_text: Option<&'a str>,
    pub sink_package: &'a str,
    pub sink_operation: &'a str,
    pub service: Option<&'a str>,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: Option<&'a str>,
    pub timestamp: Option<&'a str>,
}

/// Single tool entry from an MCP `tools/list` response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolListItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schema_descriptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_risk: Option<ToolRiskClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

/// Contextual request passed into `Engine::evaluate_mcp_tool_list`.
#[derive(Debug, Clone)]
pub struct McpToolListRequest<'a> {
    pub server_identity: &'a str,
    pub tools: &'a [McpToolListItem],
    pub role: Option<&'a str>,
    pub sink_package: &'a str,
    pub sink_operation: &'a str,
    pub service: Option<&'a str>,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub timestamp: Option<&'a str>,
}

/// Per-tool decision produced while filtering an MCP `tools/list` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolListDecision {
    pub name: String,
    pub allowed: bool,
    pub verdict: Verdict,
    pub risk: ToolRiskClass,
}

/// Filtering outcome for an MCP `tools/list` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpListToolsOutcome {
    pub allowed_names: Vec<String>,
    pub removed_names: Vec<String>,
    pub decisions: Vec<McpToolListDecision>,
}
