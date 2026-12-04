//! `Engine` integration for MCP tool authorization and `tools/list` filtering.

use crate::engine::Engine;
use crate::event::{Event, McpInfo, SinkInfo};
use crate::mcp::evaluator::evaluate_mcp_tool;
use crate::mcp::{
    McpListToolsOutcome, McpToolListDecision, McpToolListRequest, McpToolRequest,
    RULE_MCP_TOOL_ROLE_DENIED,
};
use crate::verdict::{Action, Verdict};

impl Engine {
    /// Authorize a single MCP tool invocation or metadata check and emit a privacy-safe
    /// `metadata_only` event on detection (NEVER including raw tool arguments or env vars).
    pub fn authorize_mcp_tool(&self, req: &McpToolRequest<'_>) -> Verdict {
        self.authorize_mcp_tool_outcome(req).verdict
    }

    pub(crate) fn authorize_mcp_tool_outcome(
        &self,
        req: &McpToolRequest<'_>,
    ) -> crate::mcp::McpEvaluationOutcome {
        let cfg = self.config();
        let outcome = evaluate_mcp_tool(&cfg, req);

        if outcome.verdict.action != Action::Allow {
            let event_id = match req.event_id {
                Some(id) if !id.is_empty() => id.to_string(),
                _ => self.next_event_id(),
            };
            let at = req
                .timestamp
                .filter(|t| !t.is_empty())
                .unwrap_or("1970-01-01T00:00:00Z")
                .to_string();
            let rule_id = outcome
                .verdict
                .rule_id
                .clone()
                .unwrap_or_else(|| RULE_MCP_TOOL_ROLE_DENIED.to_string());

            // Privacy invariant: payload metadata is derived strictly from server/tool identifiers,
            // NEVER from tool arguments, env vars, or poisoned description text.
            let safe_payload_meta = format!("mcp:{}:{}", req.server_identity, req.tool_name);
            let mcp_info = McpInfo {
                server_identity: req.server_identity.to_string(),
                tool: req.tool_name.to_string(),
                risk: outcome.risk.as_event_risk_str().to_string(),
            };

            let event = Event::from_detection_with_context(
                event_id,
                at,
                rule_id,
                outcome.category,
                outcome.severity,
                outcome.verdict.action,
                cfg.version,
                SinkInfo::new("mcp", req.sink_package, req.sink_operation, None),
                None,
                &safe_payload_meta,
                cfg.reporting.mode,
                req.request.clone(),
                req.actor.clone(),
                None,
                Some(mcp_info),
            );
            self.record_event(event);
        }

        outcome
    }

    /// Evaluate every tool in an MCP `tools/list` response, filtering out policy-denied
    /// and description-poisoned tools while emitting `metadata_only` events for each hit.
    pub fn evaluate_mcp_tool_list(&self, req: &McpToolListRequest<'_>) -> McpListToolsOutcome {
        let mut allowed_names = Vec::with_capacity(req.tools.len());
        let mut removed_names = Vec::new();
        let mut decisions = Vec::with_capacity(req.tools.len());

        for item in req.tools {
            let tool_req = McpToolRequest {
                server_identity: req.server_identity,
                tool_name: &item.name,
                role: req.role,
                tool_risk: item.tool_risk,
                read_only_hint: item.read_only_hint,
                destructive_hint: item.destructive_hint,
                open_world_hint: item.open_world_hint,
                tool_description: item.description.as_deref(),
                schema_descriptions: &item.schema_descriptions,
                arguments_text: None,
                sink_package: req.sink_package,
                sink_operation: req.sink_operation,
                service: req.service,
                request: req.request.clone(),
                actor: req.actor.clone(),
                event_id: None,
                timestamp: req.timestamp,
            };

            let outcome = self.authorize_mcp_tool_outcome(&tool_req);
            let allowed = outcome.verdict.action != Action::Block;

            if allowed {
                allowed_names.push(item.name.clone());
            } else {
                removed_names.push(item.name.clone());
            }
            decisions.push(McpToolListDecision {
                name: item.name.clone(),
                allowed,
                verdict: outcome.verdict,
                risk: outcome.risk,
            });
        }

        McpListToolsOutcome {
            allowed_names,
            removed_names,
            decisions,
        }
    }
}
