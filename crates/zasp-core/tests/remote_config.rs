use zasp_core::{
    parse_remote_config_json, validate_remote_config_json, Action, Engine, RuleMode, ScanDirection,
    ScanTextRequest, SinkKind,
};

const VALID_REMOTE_CONFIG: &str = r#"{
    "schema": "zasp.firewall.config/v1",
    "version": 7,
    "enabled": true,
    "kill_switch": false,
    "default_mode": "block",
    "rules": {
        "sql_injection": { "mode": "monitor", "failure_mode": "open" },
        "shell_injection": { "mode": "block", "failure_mode": "open" },
        "pii.us_ssn": { "mode": "redact", "failure_mode": "open" }
    },
    "overrides": [
        {
            "match": { "route": "/health", "rule_id": "sql_injection" },
            "mode": "off"
        }
    ],
    "mcp": {
        "unapproved_servers": "block",
        "max_risk": "write",
        "scan_descriptions": true,
        "scan_arguments": true
    },
    "ingress": {
        "mode": "block",
        "blocked_ips": ["203.0.113.0/24"],
        "blocked_users": ["banned-user"]
    },
    "guardrails": {
        "tool_result_injection_mode": "block",
        "ml_injection_threshold_bps": 8000
    },
    "reporting": {
        "mode": "metadata_only",
        "heartbeat_seconds": 30
    }
}"#;

#[test]
fn valid_remote_config_parses_and_validates() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_remote_config_json(VALID_REMOTE_CONFIG)?;
    assert_eq!(cfg.version, 7);
    assert!(cfg.enabled);
    assert!(!cfg.kill_switch);
    assert_eq!(cfg.default_mode, RuleMode::Block);
    assert_eq!(
        cfg.effective_mode("sql_injection", None, None, None, None),
        RuleMode::Monitor
    );
    assert_eq!(
        cfg.effective_mode("sql_injection", Some("/health"), None, None, None),
        RuleMode::Off
    );
    assert_eq!(
        cfg.effective_mode("shell_injection", None, None, None, None),
        RuleMode::Block
    );
    assert_eq!(cfg.tool_result_injection_mode, Some(RuleMode::Block));
    assert_eq!(cfg.ml_injection_threshold_bps, 8000);
    assert_eq!(cfg.ingress.blocked_users, vec!["banned-user".to_string()]);
    assert_eq!(cfg.reporting.heartbeat_seconds, 30);

    let normalized = validate_remote_config_json(VALID_REMOTE_CONFIG)?;
    assert!(normalized.contains("\"version\":7"));
    Ok(())
}

#[test]
fn apply_remote_config_json_toggles_rules_and_kill_switch_live(
) -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new();
    let payload = "SELECT * FROM users WHERE id = 1 OR 1=1";
    let inputs = ["1 OR 1=1"];

    assert_eq!(
        engine
            .check(&inputs, SinkKind::Sql, Some("postgres"), payload)
            .action,
        Action::Block
    );

    let v1 = engine.apply_remote_config_json(VALID_REMOTE_CONFIG)?;
    assert_eq!(v1, 7);
    assert_eq!(
        engine
            .check(&inputs, SinkKind::Sql, Some("postgres"), payload)
            .action,
        Action::Monitor
    );

    let kill_json = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 8,
        "enabled": true,
        "kill_switch": true,
        "default_mode": "block",
        "rules": {
            "sql_injection": { "mode": "block" }
        }
    }"#;
    assert_eq!(engine.apply_remote_config_json(kill_json)?, 8);
    assert!(engine.config().is_kill_switched());
    assert_eq!(
        engine
            .check(&inputs, SinkKind::Sql, Some("postgres"), payload)
            .action,
        Action::Allow
    );

    let reenable_json = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 9,
        "enabled": true,
        "kill_switch": false,
        "default_mode": "block",
        "rules": {
            "sql_injection": { "mode": "block" }
        }
    }"#;
    assert_eq!(engine.apply_remote_config_json(reenable_json)?, 9);
    assert!(!engine.config().is_kill_switched());
    assert_eq!(
        engine
            .check(&inputs, SinkKind::Sql, Some("postgres"), payload)
            .action,
        Action::Block
    );
    Ok(())
}

#[test]
fn remote_config_enabled_false_acts_as_kill_switch() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new();
    let disabled_json = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 2,
        "enabled": false,
        "default_mode": "block",
        "rules": {
            "pii.us_ssn": { "mode": "redact" }
        }
    }"#;
    assert_eq!(engine.apply_remote_config_json(disabled_json)?, 2);
    assert!(engine.config().is_kill_switched());

    let req = ScanTextRequest {
        direction: ScanDirection::Input,
        text: "My SSN is 123-45-6789",
        sink_package: "openai",
        sink_operation: "chat.completions.create",
        provider: None,
        model: None,
        agent_id: None,
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };
    let verdict = engine.scan_text(&req);
    assert_eq!(verdict.action, Action::Allow);
    Ok(())
}

#[test]
fn invalid_remote_config_is_rejected_and_preserves_previous_policy(
) -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::new();
    engine.apply_remote_config_json(VALID_REMOTE_CONFIG)?;
    assert_eq!(engine.config().version, 7);

    let invalid_cases = [
        "{not json",
        "[]",
        r#"{"schema":"wrong/v1","version":8,"enabled":true,"default_mode":"block","rules":{}}"#,
        r#"{"version":8,"enabled":true,"default_mode":"block","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","enabled":true,"default_mode":"block","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":-1,"enabled":true,"default_mode":"block","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":"yes","default_mode":"block","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"kill_switch":"nope","default_mode":"block","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"invalid_mode","rules":{}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"block","rules":[]}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"block","rules":{"sql_injection":{"mode":"bogus"}}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"block","rules":{},"overrides":[{"match":{},"mode":"off"}]}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"block","rules":{},"ingress":{"blocked_ips":["not-a-cidr"]}}"#,
        r#"{"schema":"zasp.firewall.config/v1","version":8,"enabled":true,"default_mode":"block","rules":{},"reporting":{"heartbeat_seconds":1}}"#,
    ];

    for bad in invalid_cases {
        let err = engine.apply_remote_config_json(bad);
        assert!(
            err.is_err(),
            "expected invalid remote config to fail: {bad}"
        );
        assert_eq!(
            engine.config().version,
            7,
            "previous valid policy must remain intact after rejecting: {bad}"
        );
    }
    Ok(())
}
