//! Tests for Task 2.6 core reliability controls: kill switch, check deadline config, scan budget.

use zasp_core::{Action, Config, Engine, SinkKind};

#[test]
fn kill_switch_disables_all_detectors_and_resumes_on_swap() {
    let engine = Engine::new();

    // Baseline: all four classic rules block.
    assert_eq!(
        engine
            .check(
                &["' OR '1'='1"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE name = '' OR '1'='1'"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(&["; id"], SinkKind::Shell, Some("sh"), "echo hello; id")
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &["../../etc/passwd"],
                SinkKind::Path,
                Some("posix"),
                "/var/app/../../etc/passwd"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check_ssrf(
                &["http://169.254.169.254/latest/meta-data/"],
                None,
                "http://169.254.169.254/latest/meta-data/",
                &["169.254.169.254".to_string()]
            )
            .action,
        Action::Block
    );

    // Live config swap enabling kill_switch immediately bypasses all detection.
    let kill_json = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 10,
        "enabled": true,
        "kill_switch": true,
        "default_mode": "block",
        "rules": {
            "sql_injection": {"mode": "block"},
            "shell_injection": {"mode": "block"},
            "path_traversal": {"mode": "block"},
            "ssrf": {"mode": "block"}
        }
    }"#;
    assert_eq!(engine.swap_config_json(kill_json).ok(), Some(10));
    assert!(engine.config().is_kill_switched());

    assert_eq!(
        engine
            .check(
                &["' OR '1'='1"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE name = '' OR '1'='1'"
            )
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check(&["; id"], SinkKind::Shell, Some("sh"), "echo hello; id")
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check(
                &["../../etc/passwd"],
                SinkKind::Path,
                Some("posix"),
                "/var/app/../../etc/passwd"
            )
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check_ssrf(
                &["http://169.254.169.254/latest/meta-data/"],
                None,
                "http://169.254.169.254/latest/meta-data/",
                &["169.254.169.254".to_string()]
            )
            .action,
        Action::Allow
    );

    // Live swap turning kill_switch back off immediately restores blocking.
    let active_json = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 11,
        "enabled": true,
        "kill_switch": false,
        "default_mode": "block",
        "rules": {
            "sql_injection": {"mode": "block"}
        }
    }"#;
    assert_eq!(engine.swap_config_json(active_json).ok(), Some(11));
    assert!(!engine.config().is_kill_switched());
    assert_eq!(
        engine
            .check(
                &["' OR '1'='1"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE name = '' OR '1'='1'"
            )
            .action,
        Action::Block
    );
}

#[test]
fn check_deadline_and_payload_budget_config_validated_and_enforced() {
    let default_cfg = Config::default();
    assert_eq!(default_cfg.check_deadline_ms, 25);
    assert!(default_cfg.max_payload_scan_bytes >= 65_536);

    let engine = Engine::new();
    // Invalid max_payload_scan_bytes = 0 must be rejected without clobbering active config.
    let bad_budget = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 20,
        "enabled": true,
        "default_mode": "block",
        "rules": {},
        "max_payload_scan_bytes": 0
    }"#;
    assert!(engine.swap_config_json(bad_budget).is_err());
    assert_eq!(engine.config().version, 0);

    // Small payload scan budget cleanly fails open on oversized payloads instead of stalling.
    let small_budget = r#"{
        "schema": "zasp.firewall.config/v1",
        "version": 21,
        "enabled": true,
        "default_mode": "block",
        "rules": {"sql_injection": {"mode": "block"}},
        "check_deadline_ms": 10,
        "max_payload_scan_bytes": 1024
    }"#;
    assert_eq!(engine.swap_config_json(small_budget).ok(), Some(21));
    assert_eq!(engine.config().check_deadline_ms, 10);

    let oversized = format!(
        "SELECT * FROM logs WHERE pad = '{}' AND name = '' OR '1'='1'",
        "a".repeat(2048)
    );
    let verdict = engine.check(
        &["' OR '1'='1"],
        SinkKind::Sql,
        Some("postgres"),
        &oversized,
    );
    assert_eq!(verdict.action, Action::Allow);
}
