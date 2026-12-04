//! Rust corpus evaluator used by Gate 5 cross-language parity checks.
//!
//! Reads a JSON array of corpus cases from stdin and prints a JSON array of
//! `{id, action, rule_id, redacted_text}` results to stdout.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};
use zasp_core::{
    Action, Config, Engine, McpConfig, McpToolRequest, ProtectedTable, RuleMode, SinkKind,
    TenantIdorCheckRequest, TenantIdorConfig, ToolRiskClass,
};

#[derive(Debug, Deserialize)]
struct TenantIdorCaseSpec {
    tenant_id: String,
    #[serde(default)]
    params: Option<Vec<String>>,
    #[serde(default)]
    named_params: Option<BTreeMap<String, String>>,
    protected_tables: Vec<ProtectedTable>,
    #[serde(default)]
    mode: Option<RuleMode>,
}

#[derive(Debug, Deserialize)]
struct McpCaseSpec {
    server_identity: String,
    tool: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    risk: Option<ToolRiskClass>,
    #[serde(default)]
    read_only_hint: Option<bool>,
    #[serde(default)]
    destructive_hint: Option<bool>,
    #[serde(default)]
    open_world_hint: Option<bool>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    schema_descriptions: Vec<String>,
    #[serde(default)]
    arguments: Option<String>,
    #[serde(default)]
    config: Option<McpConfig>,
}

#[derive(Debug, Deserialize)]
struct InputCase {
    id: String,
    sink: String,
    dialect: Option<String>,
    #[serde(default)]
    inputs: Vec<String>,
    payload: String,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    resolved_ip: Option<String>,
    #[serde(default)]
    resolved_ips: Option<Vec<String>>,
    #[serde(default)]
    mcp: Option<McpCaseSpec>,
    #[serde(default)]
    tenant_idor: Option<TenantIdorCaseSpec>,
}

#[derive(Debug, Serialize)]
struct CaseOutput {
    id: String,
    action: &'static str,
    rule_id: Option<String>,
    redacted_text: Option<String>,
}

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Redact => "redact",
        Action::Block => "block",
    }
}

fn eval_mcp(default_engine: &Engine, spec: &McpCaseSpec) -> zasp_core::Verdict {
    let req = McpToolRequest {
        server_identity: &spec.server_identity,
        tool_name: &spec.tool,
        role: spec.role.as_deref(),
        tool_risk: spec.risk,
        read_only_hint: spec.read_only_hint,
        destructive_hint: spec.destructive_hint,
        open_world_hint: spec.open_world_hint,
        tool_description: spec.description.as_deref(),
        schema_descriptions: &spec.schema_descriptions,
        arguments_text: spec.arguments.as_deref(),
        sink_package: "mcp",
        sink_operation: "call_tool",
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };
    if let Some(mcp_cfg) = &spec.config {
        let cfg = Config {
            mcp: mcp_cfg.clone(),
            ..Default::default()
        };
        let custom_engine = Engine::with_config(cfg);
        custom_engine.authorize_mcp_tool(&req)
    } else {
        default_engine.authorize_mcp_tool(&req)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    let cases: Vec<InputCase> = serde_json::from_str(&raw)?;
    let engine = Engine::new();

    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let verdict = if let Some(spec) = &case.tenant_idor {
            let cfg = Config {
                tenant_idor: TenantIdorConfig {
                    mode: spec.mode.unwrap_or(RuleMode::Block),
                    protected_tables: spec.protected_tables.clone(),
                },
                ..Default::default()
            };
            let tidor_engine = Engine::with_config(cfg);
            tidor_engine.check_tenant_idor(&TenantIdorCheckRequest {
                sql: &case.payload,
                dialect: case.dialect.as_deref(),
                tenant_id: Some(&spec.tenant_id),
                params: spec.params.as_deref(),
                named_params: spec.named_params.as_ref(),
                sink_package: "sql",
                sink_operation: "execute",
                service: None,
                request: None,
                actor: None,
                event_id: None,
                timestamp: None,
            })
        } else {
            match SinkKind::parse(&case.sink) {
                Some(SinkKind::Mcp) => match &case.mcp {
                    Some(spec) => eval_mcp(&engine, spec),
                    None => zasp_core::Verdict::allow(),
                },
                Some(kind) => {
                    let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
                    if kind == SinkKind::Shell {
                        if let Some(argv) = &case.argv {
                            engine.check_shell_argv(&refs, argv, &case.payload)
                        } else {
                            engine.check(&refs, kind, case.dialect.as_deref(), &case.payload)
                        }
                    } else if kind == SinkKind::Ssrf {
                        let mut ips = case.resolved_ips.unwrap_or_default();
                        if let Some(ip) = case.resolved_ip {
                            if !ip.is_empty() && !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                        engine.check_ssrf(&refs, case.dialect.as_deref(), &case.payload, &ips)
                    } else {
                        engine.check(&refs, kind, case.dialect.as_deref(), &case.payload)
                    }
                }
                None => zasp_core::Verdict::allow(),
            }
        };
        results.push(CaseOutput {
            id: case.id,
            action: action_to_str(verdict.action),
            rule_id: verdict.rule_id,
            redacted_text: verdict.redacted_text,
        });
    }

    println!("{}", serde_json::to_string(&results)?);
    Ok(())
}
