//! Unit and policy integration tests for Task 8.3: blocked users, IP ranges, and bot lists.

use zasp_core::event::{ActorInfo, EventCategory, RequestInfo};
use zasp_core::ingress::{
    IngressCheckRequest, RULE_BLOCKED_BOT, RULE_BLOCKED_IP, RULE_BLOCKED_USER,
};
use zasp_core::policy_toml::parse_policy_toml;
use zasp_core::{Action, Config, Engine};

fn eval_ingress(
    engine: &Engine,
    client_ip: Option<&str>,
    forwarded_for: Option<&str>,
    user_agent: Option<&str>,
    user_id: Option<&str>,
) -> zasp_core::Verdict {
    let req = RequestInfo {
        id: Some("req-ingress-1".to_string()),
        method: Some("GET".to_string()),
        route: Some("/api/orders".to_string()),
        client_ip: client_ip.map(str::to_string),
        user_agent: user_agent.map(str::to_string),
    };
    let actor = user_id.map(|uid| ActorInfo {
        user_id: Some(uid.to_string()),
        ..ActorInfo::default()
    });
    engine.check_ingress(&IngressCheckRequest {
        client_ip,
        forwarded_for,
        user_agent,
        user_id,
        route: Some("/api/orders"),
        method: Some("GET"),
        service: Some("checkout"),
        sink_package: "test",
        request: Some(req),
        actor,
        event_id: "evt-ingress-1".to_string(),
        timestamp: "2026-12-04T00:00:00Z".to_string(),
    })
}

#[test]
fn default_config_has_no_ingress_rules_and_allows_all() {
    let engine = Engine::with_config(Config::default());
    assert!(!engine.has_ingress_rules());
    let verdict = eval_ingress(
        &engine,
        Some("203.0.113.42"),
        None,
        Some("sqlmap/1.7"),
        Some("user_1"),
    );
    assert_eq!(verdict.action, Action::Allow);
    assert_eq!(engine.buffered_events(), 0);
}

#[test]
fn blocks_exact_ipv4_ipv4_cidr_ipv6_cidr_and_mapped_ipv6_while_allowing_neighbors(
) -> Result<(), String> {
    let toml = r#"
[firewall]
mode = "block"

[ingress]
blocked_ips = [
    "198.51.100.42",
    "203.0.113.0/24",
    "2001:db8:bad::/48",
]
"#;
    let cfg = parse_policy_toml(toml).map_err(|e| e.to_string())?;
    let engine = Engine::with_config(cfg);
    assert!(engine.has_ingress_rules());

    let v_exact = eval_ingress(&engine, Some("198.51.100.42"), None, None, None);
    assert_eq!(v_exact.action, Action::Block);
    assert_eq!(v_exact.rule_id.as_deref(), Some(RULE_BLOCKED_IP));

    let v_adj = eval_ingress(&engine, Some("198.51.100.43"), None, None, None);
    assert_eq!(v_adj.action, Action::Allow);

    assert_eq!(
        eval_ingress(&engine, Some("203.0.113.1"), None, None, None).action,
        Action::Block
    );
    assert_eq!(
        eval_ingress(&engine, Some("203.0.113.254"), None, None, None).action,
        Action::Block
    );
    assert_eq!(
        eval_ingress(&engine, Some("::ffff:203.0.113.55"), None, None, None).action,
        Action::Block
    );
    assert_eq!(
        eval_ingress(&engine, Some("203.0.114.1"), None, None, None).action,
        Action::Allow
    );
    assert_eq!(
        eval_ingress(&engine, Some("203.0.112.255"), None, None, None).action,
        Action::Allow
    );

    assert_eq!(
        eval_ingress(&engine, Some("2001:db8:bad:1::99"), None, None, None).action,
        Action::Block
    );
    assert_eq!(
        eval_ingress(&engine, Some("2001:db8:bae::1"), None, None, None).action,
        Action::Allow
    );

    let batch = engine.drain_event_batch("inst-1", 50);
    assert!(!batch.events.is_empty());
    assert_eq!(batch.events[0].rule_id, RULE_BLOCKED_IP);
    assert_eq!(batch.events[0].category, EventCategory::Ingress);
    assert_eq!(batch.events[0].sink.kind, "ingress");
    assert!(batch.events[0].evidence.is_none());
    Ok(())
}

#[test]
fn trusted_proxies_extract_real_client_ip_from_xff_without_allowing_spoof_bypass(
) -> Result<(), String> {
    let toml = r#"
[ingress]
blocked_ips = ["203.0.113.0/24"]
trusted_proxies = ["10.0.0.0/8", "127.0.0.1/32"]
"#;
    let engine = Engine::with_config(parse_policy_toml(toml).map_err(|e| e.to_string())?);

    let v_via_proxy = eval_ingress(
        &engine,
        Some("10.1.2.3"),
        Some("203.0.113.9, 10.9.9.9"),
        None,
        None,
    );
    assert_eq!(v_via_proxy.action, Action::Block);
    assert_eq!(v_via_proxy.rule_id.as_deref(), Some(RULE_BLOCKED_IP));

    let v_benign_proxy = eval_ingress(&engine, Some("10.1.2.3"), Some("198.51.100.7"), None, None);
    assert_eq!(v_benign_proxy.action, Action::Allow);

    let v_spoof = eval_ingress(
        &engine,
        Some("203.0.113.44"),
        Some("198.51.100.7"),
        None,
        None,
    );
    assert_eq!(v_spoof.action, Action::Block);
    Ok(())
}

#[test]
fn blocks_configured_bots_and_optional_known_scanners_case_insensitively() -> Result<(), String> {
    let toml = r#"
[ingress]
blocked_bots = ["sqlmap", "nikto", "CustomBadBot"]
block_known_scanners = true
"#;
    let engine = Engine::with_config(parse_policy_toml(toml).map_err(|e| e.to_string())?);

    let v_sqlmap = eval_ingress(
        &engine,
        Some("198.51.100.1"),
        None,
        Some("SqlMap/1.7.8"),
        None,
    );
    assert_eq!(v_sqlmap.action, Action::Block);
    assert_eq!(v_sqlmap.rule_id.as_deref(), Some(RULE_BLOCKED_BOT));

    let v_custom = eval_ingress(
        &engine,
        Some("198.51.100.1"),
        None,
        Some("Mozilla/5.0 (compatible; custombadbot/2.0)"),
        None,
    );
    assert_eq!(v_custom.action, Action::Block);

    let v_known_scanner = eval_ingress(
        &engine,
        Some("198.51.100.1"),
        None,
        Some("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"),
        None,
    );
    assert_eq!(v_known_scanner.action, Action::Block);

    for ua in [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0",
        "curl/8.7.1",
        "python-httpx/0.28.1",
    ] {
        assert_eq!(
            eval_ingress(&engine, Some("198.51.100.1"), None, Some(ua), None).action,
            Action::Allow,
            "benign UA should not be blocked: {ua}"
        );
    }
    Ok(())
}

#[test]
fn blocks_configured_users_and_supports_monitor_mode() -> Result<(), String> {
    let toml = r#"
[ingress]
blocked_users = ["user_banned_1", "svc_revoked"]
"#;
    let engine = Engine::with_config(parse_policy_toml(toml).map_err(|e| e.to_string())?);

    let v_blocked = eval_ingress(
        &engine,
        Some("198.51.100.1"),
        None,
        None,
        Some("user_banned_1"),
    );
    assert_eq!(v_blocked.action, Action::Block);
    assert_eq!(v_blocked.rule_id.as_deref(), Some(RULE_BLOCKED_USER));

    assert_eq!(
        eval_ingress(
            &engine,
            Some("198.51.100.1"),
            None,
            None,
            Some("user_banned_10")
        )
        .action,
        Action::Allow
    );

    let monitor_toml = r#"
[ingress]
mode = "monitor"
blocked_users = ["user_banned_1"]
"#;
    let mon_engine =
        Engine::with_config(parse_policy_toml(monitor_toml).map_err(|e| e.to_string())?);
    let v_mon = eval_ingress(
        &mon_engine,
        Some("198.51.100.1"),
        None,
        None,
        Some("user_banned_1"),
    );
    assert_eq!(v_mon.action, Action::Monitor);
    assert_eq!(v_mon.rule_id.as_deref(), Some(RULE_BLOCKED_USER));
    assert_eq!(mon_engine.buffered_events(), 1);
    Ok(())
}

#[test]
fn policy_toml_rejects_malformed_cidrs_and_invalid_ingress_fields() {
    for bad in [
        "[ingress]\nblocked_ips = [\"203.0.113.0/33\"]\n",
        "[ingress]\nblocked_ips = [\"203.0.113.0/-1\"]\n",
        "[ingress]\nblocked_ips = [\"999.1.1.1\"]\n",
        "[ingress]\nblocked_ips = [\"not-an-ip\"]\n",
        "[ingress]\nblocked_ips = [\"2001:db8::/129\"]\n",
        "[ingress]\nblocked_ips = [\"10.0.0.0/abc\"]\n",
        "[ingress]\ntrusted_proxies = [\"invalid/24\"]\n",
        "[ingress]\nblocked_users = [\"\"]\n",
        "[ingress]\nblocked_bots = [\"\"]\n",
        "[ingress]\nunknown_key = true\n",
    ] {
        assert!(
            parse_policy_toml(bad).is_err(),
            "expected malformed ingress policy to be rejected: {bad}"
        );
    }
}
