use zasp_core::config::RuleMode;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::policy_toml::{parse_policy_toml, validate_policy_toml};
use zasp_core::{
    Action, CheckRequest, Engine, InputSet, McpToolRequest, ReportingMode, ScanDirection, SinkKind,
    ToolRiskClass, UnapprovedServerPolicy,
};

#[test]
fn empty_toml_matches_secure_by_default_policy() -> Result<(), String> {
    let cfg = parse_policy_toml("").map_err(|e| format!("empty toml failed: {e}"))?;
    assert!(cfg.enabled);
    assert!(!cfg.kill_switch);
    assert_eq!(cfg.default_mode, RuleMode::Block);
    assert_eq!(
        cfg.effective_mode("sql_injection", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("shell_injection", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("path_traversal", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("ssrf", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("pii.us_ssn", None, None, None, None),
        RuleMode::Redact
    );
    assert_eq!(
        cfg.effective_mode("secret.private_key", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("injection.instruction_override", None, None, None, None),
        RuleMode::Monitor
    );
    assert_eq!(cfg.reporting.mode, ReportingMode::MetadataOnly);
    Ok(())
}

#[test]
fn full_policy_toml_parses_all_sections_and_exceptions() -> Result<(), String> {
    let raw = r#"
# Zasp local firewall policy
[firewall]
mode = "block"
version = 7

[rules]
sql_injection = "block"
shell_injection = { mode = "monitor", failure_mode = "open" }
path_traversal = "off"

[guardrails]
"pii.us_ssn" = "block"
"pii.email" = "monitor"
"injection.instruction_override" = "block"
tool_result_injection_mode = "block"
ml_injection_threshold = 0.65

[[exceptions]]
route = "/internal/reports"
method = "POST"
rule = "sql_injection"
mode = "monitor"

[[exceptions]]
route = "/health"
rule = "path_traversal"

[mcp]
unapproved_servers = "refuse"
denied_tool_risks = ["execute", "destructive"]
max_risk = "write"
default_deny = true
scan_descriptions = true
scan_arguments = true

[[mcp.registry]]
identity = "docs-mcp"
status = "approved"

[[mcp.registry]]
identity = "evil-mcp"
status = "blocked"

[mcp.roles.guest]
allow_tools = ["docs-mcp:read_*"]
deny_tools = ["*:exec_*"]
max_risk = "read"

[reporting]
mode = "metadata_only"
heartbeat_seconds = 30
file_path = "/tmp/zasp-events.jsonl"

[limits]
check_deadline_ms = 15
event_buffer_capacity = 500
max_payload_scan_bytes = 131072
"#;

    let cfg = parse_policy_toml(raw).map_err(|e| format!("valid full policy failed: {e}"))?;
    assert_eq!(cfg.version, 7);
    assert_eq!(
        cfg.effective_mode("sql_injection", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("shell_injection", None, None, None, None),
        RuleMode::Monitor
    );
    assert_eq!(
        cfg.effective_mode("path_traversal", None, None, None, None),
        RuleMode::Off
    );
    assert_eq!(
        cfg.effective_mode("pii.us_ssn", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        cfg.effective_mode("injection.instruction_override", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(cfg.tool_result_injection_mode, Some(RuleMode::Block));
    assert_eq!(cfg.ml_injection_threshold_bps, 6500);

    // Method-scoped exception only matches POST /internal/reports.
    assert_eq!(
        cfg.effective_mode_with_method(
            "sql_injection",
            Some("/internal/reports"),
            Some("POST"),
            None,
            None,
            None
        ),
        RuleMode::Monitor
    );
    assert_eq!(
        cfg.effective_mode_with_method(
            "sql_injection",
            Some("/internal/reports"),
            Some("GET"),
            None,
            None,
            None
        ),
        RuleMode::Block
    );
    // Exception omitting `mode` defaults to `off`.
    assert_eq!(
        cfg.effective_mode("path_traversal", Some("/health"), None, None, None),
        RuleMode::Off
    );

    assert_eq!(cfg.mcp.unapproved_servers, UnapprovedServerPolicy::Refuse);
    assert_eq!(
        cfg.mcp.denied_tool_risks,
        vec![ToolRiskClass::Execute, ToolRiskClass::Destructive]
    );
    assert_eq!(cfg.mcp.max_risk, Some(ToolRiskClass::Write));
    assert!(cfg.mcp.default_deny);
    assert_eq!(cfg.mcp.registry.len(), 2);
    assert!(cfg.mcp.roles.contains_key("guest"));

    assert_eq!(cfg.reporting.mode, ReportingMode::MetadataOnly);
    assert_eq!(cfg.reporting.heartbeat_seconds, 30);
    assert_eq!(
        cfg.reporting.file_path.as_deref(),
        Some("/tmp/zasp-events.jsonl")
    );
    assert_eq!(cfg.check_deadline_ms, 15);
    assert_eq!(cfg.event_buffer_capacity, 500);
    assert_eq!(cfg.max_payload_scan_bytes, 131072);

    let validated =
        validate_policy_toml(raw).map_err(|e| format!("validate_policy_toml failed: {e}"))?;
    assert!(validated.contains("\"zasp.firewall.config/v1\""));
    Ok(())
}

#[test]
fn invalid_policy_toml_is_rejected_and_preserves_previous_engine_policy() -> Result<(), String> {
    let engine = Engine::new();
    let inputs = InputSet::from_raw_values(["' OR '1'='1"]);
    let payload = "SELECT * FROM users WHERE name = '' OR '1'='1'";

    // Initial built-in policy blocks SQLi.
    let v1 = engine.check(&["' OR '1'='1"], SinkKind::Sql, Some("postgres"), payload);
    assert_eq!(v1.action, Action::Block);

    // Switch to monitor mode via valid TOML.
    let v_mon = engine
        .apply_policy_toml("[firewall]\nmode = \"monitor\"\n")
        .map_err(|e| format!("monitor policy failed: {e}"))?;
    assert!(v_mon >= 1);
    let v2 = engine.check(&["' OR '1'='1"], SinkKind::Sql, Some("postgres"), payload);
    assert_eq!(v2.action, Action::Monitor);

    // Invalid cases must ALL fail and preserve `monitor` mode.
    let bad_inputs = [
        "[firewall\nmode = \"block\"\n",
        "[firewall]\nmode = \"destroy_everything\"\n",
        "[unknown_section]\nfoo = \"bar\"\n",
        "[firewall]\nunknown_key = true\n",
        "[limits]\ncheck_deadline_ms = -5\n",
        "[limits]\ncheck_deadline_ms = 0\n",
        "[limits]\nevent_buffer_capacity = 0\n",
        "[reporting]\nmode = \"raw_unredacted\"\n",
        "[reporting]\nheartbeat_seconds = 1\n",
        "[[exceptions]]\nmode = \"off\"\n",
        "[mcp]\nunapproved_servers = \"explode\"\n",
        "[mcp]\ndenied_tool_risks = [\"banana\"]\n",
        "[rules]\nsql_injection = \"invalid_mode\"\n",
        "[guardrails]\nml_injection_threshold = 1.5\n",
    ];

    for bad in bad_inputs {
        assert!(
            engine.apply_policy_toml(bad).is_err(),
            "expected invalid TOML to be rejected: {bad:?}"
        );
        // Active policy must remain unchanged (`monitor`, same version).
        assert_eq!(engine.config().version, v_mon);
        let req = CheckRequest {
            inputs: &inputs,
            sink_kind: SinkKind::Sql,
            sink_package: "psycopg2",
            sink_operation: "cursor.execute",
            dialect: Some("postgres"),
            payload,
            argv: None,
            resolved_ips: None,
            service: Some("svc"),
            request: Some(RequestInfo {
                id: Some("req_1".to_string()),
                method: Some("GET".to_string()),
                route: Some("/users".to_string()),
                ..RequestInfo::default()
            }),
            actor: Some(ActorInfo::default()),
            event_id: None,
            timestamp: None,
        };
        assert_eq!(engine.check_request(&req).action, Action::Monitor);
    }

    // Valid switch back to block mode succeeds and enforces again.
    let v_blk = engine
        .apply_policy_toml("[firewall]\nmode = \"block\"\n")
        .map_err(|e| format!("block policy failed: {e}"))?;
    assert!(v_blk > v_mon);
    assert_eq!(
        engine
            .check(&["' OR '1'='1"], SinkKind::Sql, Some("postgres"), payload)
            .action,
        Action::Block
    );

    // Guardrail + MCP checks also respond to TOML updates.
    engine
        .apply_policy_toml(
            r#"
[firewall]
mode = "block"
[guardrails]
"pii.us_ssn" = "block"
[mcp]
unapproved_servers = "refuse"
"#,
        )
        .map_err(|e| format!("guardrail+mcp toml failed: {e}"))?;

    let ssn_verdict = engine.scan_guardrails(ScanDirection::Input, "My SSN is 123-45-6789");
    assert_eq!(ssn_verdict.action, Action::Block);

    let mcp_req = McpToolRequest {
        server_identity: "rogue-mcp",
        tool_name: "read_file",
        role: Some("guest"),
        tool_risk: None,
        tool_description: None,
        schema_descriptions: &[],
        arguments_text: None,
        read_only_hint: Some(true),
        destructive_hint: None,
        open_world_hint: None,
        sink_package: "mcp",
        sink_operation: "call_tool",
        service: Some("svc"),
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };
    let mcp_verdict = engine.authorize_mcp_tool(&mcp_req);
    assert_eq!(mcp_verdict.action, Action::Block);
    Ok(())
}
