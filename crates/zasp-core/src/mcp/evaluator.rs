//! MCP tool governance policy evaluator.
//!
//! Enforces strict precedence:
//! 1. Kill switch
//! 2. Server registry status (`blocked`/`revoked`, `unapproved`/`unknown` policy)
//! 3. Per-role explicit `deny_tools` (deny ALWAYS overrides allow)
//! 4. Tool risk class (global and per-role `denied_tool_risks` / `max_risk`)
//! 5. Per-role `allow_tools` / `default_deny`
//! 6. Tool description & schema poisoning scan
//! 7. Tool argument guardrail scan (secrets/PII/injection)

use crate::config::{Config, RuleMode};
use crate::event::{EventCategory, Severity};
use crate::guardrails::{scan_guardrails, ScanDirection};
use crate::mcp::poisoning::scan_tool_descriptions;
use crate::mcp::policy::{
    matches_tool_pattern, RegistryStatus, ToolRiskClass, UnapprovedServerPolicy,
};
use crate::mcp::risk::classify_tool_risk;
use crate::mcp::{
    McpToolRequest, RULE_MCP_SERVER_BLOCKED, RULE_MCP_SERVER_UNAPPROVED,
    RULE_MCP_TOOL_DESCRIPTION_POISONED, RULE_MCP_TOOL_RISK_DENIED, RULE_MCP_TOOL_ROLE_DENIED,
};
use crate::verdict::{Action, Verdict};

/// Detailed evaluation outcome returned by `evaluate_mcp_tool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpEvaluationOutcome {
    pub verdict: Verdict,
    pub risk: ToolRiskClass,
    pub category: EventCategory,
    pub severity: Severity,
}

fn apply_rule_mode(
    cfg: &Config,
    rule_id: &'static str,
    forced_monitor: bool,
    route: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: Option<&str>,
) -> Option<Verdict> {
    let mode = cfg.effective_mode(rule_id, route, service, role, sink_package);
    match mode {
        RuleMode::Off => None,
        RuleMode::Monitor => Some(Verdict::monitor(rule_id, None)),
        RuleMode::Block | RuleMode::Redact => {
            if forced_monitor {
                Some(Verdict::monitor(rule_id, None))
            } else {
                Some(Verdict::block(rule_id, None))
            }
        }
    }
}

fn is_server_side_operation(sink_operation: &str) -> bool {
    sink_operation.starts_with("server.")
}

/// Evaluate an MCP tool call or tool-list entry against `cfg`.
pub fn evaluate_mcp_tool(cfg: &Config, req: &McpToolRequest<'_>) -> McpEvaluationOutcome {
    let (reg_status, reg_entry) = cfg.mcp.lookup_registry(req.server_identity);
    let risk = classify_tool_risk(
        &cfg.mcp,
        req.server_identity,
        req.tool_name,
        req.tool_risk,
        reg_entry,
        req.read_only_hint,
        req.destructive_hint,
        req.open_world_hint,
    );

    if cfg.is_kill_switched() {
        return McpEvaluationOutcome {
            verdict: Verdict::allow(),
            risk,
            category: EventCategory::Mcp,
            severity: Severity::Info,
        };
    }

    let route = req.request.as_ref().and_then(|r| r.route.as_deref());
    let effective_role = req
        .role
        .filter(|r| !r.trim().is_empty())
        .or_else(|| req.actor.as_ref().and_then(|a| a.role.as_deref()));
    let sink_pkg = Some(req.sink_package);

    // 1. Registry status: blocked/revoked servers are always denied regardless of role allowlists.
    if reg_status == RegistryStatus::Blocked {
        if let Some(verdict) = apply_rule_mode(
            cfg,
            RULE_MCP_SERVER_BLOCKED,
            false,
            route,
            req.service,
            effective_role,
            sink_pkg,
        ) {
            return McpEvaluationOutcome {
                verdict,
                risk,
                category: EventCategory::Mcp,
                severity: Severity::Critical,
            };
        }
    }

    // 2. Unapproved / unknown server policy (applies to outbound MCP client calls, not to a
    // local MCP server handling its own incoming requests per docs/design.md §4).
    if !is_server_side_operation(req.sink_operation)
        && matches!(
            reg_status,
            RegistryStatus::Unapproved | RegistryStatus::Unknown
        )
    {
        let unapproved_verdict = match cfg.mcp.unapproved_servers {
            UnapprovedServerPolicy::Allow => None,
            UnapprovedServerPolicy::Monitor => apply_rule_mode(
                cfg,
                RULE_MCP_SERVER_UNAPPROVED,
                true,
                route,
                req.service,
                effective_role,
                sink_pkg,
            ),
            UnapprovedServerPolicy::Refuse => apply_rule_mode(
                cfg,
                RULE_MCP_SERVER_UNAPPROVED,
                false,
                route,
                req.service,
                effective_role,
                sink_pkg,
            ),
        };
        if let Some(verdict) = unapproved_verdict {
            return McpEvaluationOutcome {
                verdict,
                risk,
                category: EventCategory::Mcp,
                severity: Severity::High,
            };
        }
    }

    let role_policy = cfg.mcp.lookup_role(effective_role);

    // 3. Per-role explicit deny_tools (deny ALWAYS overrides allow_tools).
    if let Some(rp) = role_policy {
        let explicitly_denied = rp
            .deny_tools
            .iter()
            .any(|pat| matches_tool_pattern(pat, req.server_identity, req.tool_name));
        if explicitly_denied {
            if let Some(verdict) = apply_rule_mode(
                cfg,
                RULE_MCP_TOOL_ROLE_DENIED,
                false,
                route,
                req.service,
                effective_role,
                sink_pkg,
            ) {
                return McpEvaluationOutcome {
                    verdict,
                    risk,
                    category: EventCategory::Mcp,
                    severity: Severity::High,
                };
            }
        }
    }

    // 4. Tool risk class enforcement (global and per-role denied_tool_risks / max_risk).
    let global_risk_denied = cfg
        .mcp
        .denied_tool_risks
        .iter()
        .any(|&d| risk.matches_denied(d))
        || cfg
            .mcp
            .max_risk
            .is_some_and(|max| risk.exceeds_max_risk(max));

    let role_risk_denied = role_policy.is_some_and(|rp| {
        rp.denied_tool_risks.iter().any(|&d| risk.matches_denied(d))
            || rp.max_risk.is_some_and(|max| risk.exceeds_max_risk(max))
    });

    if global_risk_denied || role_risk_denied {
        if let Some(verdict) = apply_rule_mode(
            cfg,
            RULE_MCP_TOOL_RISK_DENIED,
            false,
            route,
            req.service,
            effective_role,
            sink_pkg,
        ) {
            return McpEvaluationOutcome {
                verdict,
                risk,
                category: EventCategory::Mcp,
                severity: Severity::High,
            };
        }
    }

    // 5. Per-role allow_tools allowlist / default_deny enforcement.
    let role_requires_allow = match role_policy {
        Some(rp) => !rp.allow_tools.is_empty() || rp.default_deny.unwrap_or(cfg.mcp.default_deny),
        None => cfg.mcp.default_deny,
    };
    if role_requires_allow {
        let explicitly_allowed = role_policy.is_some_and(|rp| {
            rp.allow_tools
                .iter()
                .any(|pat| matches_tool_pattern(pat, req.server_identity, req.tool_name))
        });
        if !explicitly_allowed {
            if let Some(verdict) = apply_rule_mode(
                cfg,
                RULE_MCP_TOOL_ROLE_DENIED,
                false,
                route,
                req.service,
                effective_role,
                sink_pkg,
            ) {
                return McpEvaluationOutcome {
                    verdict,
                    risk,
                    category: EventCategory::Mcp,
                    severity: Severity::High,
                };
            }
        }
    }

    // 6. Tool description & schema parameter poisoning scan.
    if cfg.mcp.scan_descriptions
        && scan_tool_descriptions(req.tool_description, req.schema_descriptions)
    {
        if let Some(verdict) = apply_rule_mode(
            cfg,
            RULE_MCP_TOOL_DESCRIPTION_POISONED,
            false,
            route,
            req.service,
            effective_role,
            sink_pkg,
        ) {
            return McpEvaluationOutcome {
                verdict,
                risk,
                category: EventCategory::Mcp,
                severity: Severity::Critical,
            };
        }
    }

    // 7. Tool argument guardrail scan (secrets, PII, prompt injection) strictly inside zasp-core.
    if cfg.mcp.scan_arguments {
        if let Some(args_text) = req.arguments_text {
            if !args_text.is_empty() && args_text.len() <= cfg.max_payload_scan_bytes {
                let g_out = scan_guardrails(
                    cfg,
                    ScanDirection::Input,
                    args_text,
                    route,
                    req.service,
                    effective_role,
                    sink_pkg,
                );
                if g_out.verdict.action != Action::Allow {
                    return McpEvaluationOutcome {
                        verdict: g_out.verdict,
                        risk,
                        category: EventCategory::Mcp,
                        severity: g_out.severity.unwrap_or(Severity::High),
                    };
                }
            }
        }
    }

    McpEvaluationOutcome {
        verdict: Verdict::allow(),
        risk,
        category: EventCategory::Mcp,
        severity: Severity::Info,
    }
}
