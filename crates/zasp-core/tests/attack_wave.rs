use zasp_core::event::{ActorInfo, EventCategory, RequestInfo};
use zasp_core::input::{InputSet, InputSource};
use zasp_core::{
    parse_policy_toml, Action, AttackWaveHitRequest, CheckRequest, Config, Engine,
    IngressCheckRequest, RuleMode, SinkKind, RULE_ATTACK_WAVE,
};

fn make_hit<'a>(ip: &'a str, rule_id: &'a str, now_ms: u64) -> AttackWaveHitRequest<'a> {
    AttackWaveHitRequest {
        client_ip: Some(ip),
        forwarded_for: None,
        user_id: None,
        rule_id,
        route: Some("/orders/search"),
        method: Some("POST"),
        now_ms,
        service: Some("orders-api"),
        sink_package: "psycopg2",
        request: Some(RequestInfo {
            id: Some("req_wave".to_string()),
            method: Some("POST".to_string()),
            route: Some("/orders/search".to_string()),
            client_ip: Some(ip.to_string()),
            user_agent: None,
        }),
        actor: None,
        event_id: String::new(),
        timestamp: "2026-12-04T10:00:00Z".to_string(),
    }
}

#[test]
fn attack_wave_defaults_to_monitor_and_emits_exactly_one_event_per_wave() {
    let engine = Engine::new();
    let cfg = engine.config();
    assert!(cfg.attack_wave.enabled);
    assert_eq!(cfg.attack_wave.mode, RuleMode::Monitor);
    assert_eq!(cfg.attack_wave.threshold, 5);
    assert_eq!(cfg.attack_wave.window_secs, 60);
    assert_eq!(cfg.attack_wave.cooldown_secs, 300);
    // In default monitor mode, ingress fast-path stays false (zero benign hot-path overhead).
    assert!(!engine.has_ingress_rules());

    let mut triggers = 0_u32;
    for i in 0..15_u64 {
        let rule = if i % 2 == 0 {
            "sql_injection"
        } else {
            "path_traversal"
        };
        let decision =
            engine.record_attack_wave_hit(&make_hit("203.0.113.10", rule, 10_000 + i * 500));
        if decision.triggered {
            triggers += 1;
            assert_eq!(decision.action, Action::Monitor);
            assert_eq!(decision.rule_id.as_deref(), Some(RULE_ATTACK_WAVE));
            assert_eq!(decision.detections, 5);
        }
    }
    assert_eq!(
        triggers, 1,
        "burst of 15 attacks must trigger exactly one wave"
    );

    let events = engine.drain_events(100);
    let wave_events: Vec<_> = events
        .iter()
        .filter(|e| e.rule_id == RULE_ATTACK_WAVE)
        .collect();
    assert_eq!(wave_events.len(), 1);
    let wave_evt = &wave_events[0];
    assert_eq!(wave_evt.category, EventCategory::Ingress);
    assert_eq!(wave_evt.action, Action::Monitor);
    assert!(wave_evt.evidence.is_none());
    assert_eq!(wave_evt.payload.bytes, 0);
    let wave_meta = wave_evt.wave.as_ref();
    assert!(wave_meta.is_some());
    if let Some(meta) = wave_meta {
        assert_eq!(meta.detections, 5);
        assert_eq!(meta.distinct_rules, 2);
        assert_eq!(meta.window_secs, 60);
        assert_eq!(meta.cooldown_secs, 300);
        assert_eq!(
            meta.rules,
            vec!["path_traversal".to_string(), "sql_injection".to_string()]
        );
    }

    // Default monitor mode NEVER blocks subsequent benign requests at ingress.
    let ingress_v = engine.check_ingress_at(
        &IngressCheckRequest {
            client_ip: Some("203.0.113.10"),
            forwarded_for: None,
            user_agent: Some("Mozilla/5.0"),
            user_id: None,
            route: Some("/health"),
            method: Some("GET"),
            service: Some("orders-api"),
            sink_package: "fastapi",
            request: None,
            actor: None,
            event_id: String::new(),
            timestamp: "2026-12-04T10:00:10Z".to_string(),
        },
        20_000,
    );
    assert_eq!(ingress_v.action, Action::Allow);
}

#[test]
fn attack_wave_opt_in_block_mode_blocks_during_cooldown_and_resets_after_expiry() {
    let toml = r#"
[firewall]
mode = "block"

[attack_wave]
enabled = true
mode = "block"
threshold = 3
window_secs = 30
cooldown_secs = 120
"#;
    let cfg = match parse_policy_toml(toml) {
        Ok(c) => c,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return;
        }
    };
    assert_eq!(cfg.attack_wave.mode, RuleMode::Block);
    assert_eq!(cfg.attack_wave.threshold, 3);
    assert_eq!(cfg.attack_wave.window_secs, 30);
    assert_eq!(cfg.attack_wave.cooldown_secs, 120);

    let engine = Engine::with_config(cfg);
    assert!(engine.has_ingress_rules());

    // First 2 hits do not trigger a wave.
    assert!(
        !engine
            .record_attack_wave_hit(&make_hit("198.51.100.7", "sql_injection", 1_000))
            .triggered
    );
    assert!(
        !engine
            .record_attack_wave_hit(&make_hit("198.51.100.7", "sql_injection", 2_000))
            .triggered
    );
    // 3rd hit triggers wave 1 -> active until 3_000 + 120_000 = 123_000.
    let d3 = engine.record_attack_wave_hit(&make_hit("198.51.100.7", "sql_injection", 3_000));
    assert!(d3.triggered);
    assert_eq!(d3.action, Action::Block);

    // Hits 4..10 during active wave are suppressed (no duplicate wave events).
    for i in 4..=10_u64 {
        let d = engine.record_attack_wave_hit(&make_hit(
            "198.51.100.7",
            "sql_injection",
            3_000 + i * 100,
        ));
        assert!(!d.triggered);
        assert!(d.wave_active);
    }

    // Subsequent benign request from that IP during cooldown IS blocked at ingress, without emitting extra wave events.
    let blocked = engine.check_ingress_at(
        &IngressCheckRequest {
            client_ip: Some("198.51.100.7"),
            forwarded_for: None,
            user_agent: Some("curl/8.0"),
            user_id: None,
            route: Some("/products"),
            method: Some("GET"),
            service: Some("orders-api"),
            sink_package: "express",
            request: None,
            actor: None,
            event_id: String::new(),
            timestamp: "2026-12-04T10:01:00Z".to_string(),
        },
        60_000,
    );
    assert_eq!(blocked.action, Action::Block);
    assert_eq!(blocked.rule_id.as_deref(), Some(RULE_ATTACK_WAVE));

    // Unrelated IP is unaffected.
    let other_ip = engine.check_ingress_at(
        &IngressCheckRequest {
            client_ip: Some("198.51.100.8"),
            forwarded_for: None,
            user_agent: Some("curl/8.0"),
            user_id: None,
            route: Some("/products"),
            method: Some("GET"),
            service: Some("orders-api"),
            sink_package: "express",
            request: None,
            actor: None,
            event_id: String::new(),
            timestamp: "2026-12-04T10:01:00Z".to_string(),
        },
        60_000,
    );
    assert_eq!(other_ip.action, Action::Allow);

    // Still strictly 1 correlated attack_wave event for wave 1.
    let wave1_events: Vec<_> = engine
        .drain_events(100)
        .into_iter()
        .filter(|e| e.rule_id == RULE_ATTACK_WAVE)
        .collect();
    assert_eq!(wave1_events.len(), 1);

    // After cooldown expires (t = 123_001 ms), benign request is allowed again.
    let after_cooldown = engine.check_ingress_at(
        &IngressCheckRequest {
            client_ip: Some("198.51.100.7"),
            forwarded_for: None,
            user_agent: Some("curl/8.0"),
            user_id: None,
            route: Some("/products"),
            method: Some("GET"),
            service: Some("orders-api"),
            sink_package: "express",
            request: None,
            actor: None,
            event_id: String::new(),
            timestamp: "2026-12-04T10:03:00Z".to_string(),
        },
        125_000,
    );
    assert_eq!(after_cooldown.action, Action::Allow);

    // A fresh burst of 3 attacks after cooldown triggers wave #2 (1 new event).
    assert!(
        !engine
            .record_attack_wave_hit(&make_hit("198.51.100.7", "ssrf", 126_000))
            .triggered
    );
    assert!(
        !engine
            .record_attack_wave_hit(&make_hit("198.51.100.7", "ssrf", 127_000))
            .triggered
    );
    assert!(
        engine
            .record_attack_wave_hit(&make_hit("198.51.100.7", "ssrf", 128_000))
            .triggered
    );
    let wave2_events: Vec<_> = engine
        .drain_events(100)
        .into_iter()
        .filter(|e| e.rule_id == RULE_ATTACK_WAVE)
        .collect();
    assert_eq!(wave2_events.len(), 1);
}

#[test]
fn attack_wave_sliding_window_expires_old_hits_and_correlates_via_check_request() {
    let engine = Engine::new();
    // 3 hits at t=0, then 3 hits at t=70_000ms (> 60s window) must NOT trigger threshold=5.
    for i in 0..3_u64 {
        assert!(
            !engine
                .record_attack_wave_hit(&make_hit("192.0.2.1", "sql_injection", i * 100))
                .triggered
        );
    }
    for i in 0..3_u64 {
        assert!(
            !engine
                .record_attack_wave_hit(&make_hit("192.0.2.1", "sql_injection", 70_000 + i * 100))
                .triggered
        );
    }
    assert_eq!(engine.buffered_events(), 0);

    // Correlating automatically through Engine::check_request emits exactly 1 attack_wave event across 10 SQLi detections.
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "name", "' OR '1'='1");
    for idx in 0..10_u32 {
        let req = CheckRequest {
            inputs: &inputs,
            sink_kind: SinkKind::Sql,
            sink_package: "sqlite3",
            sink_operation: "cursor.execute",
            dialect: Some("sqlite"),
            payload: "SELECT * FROM users WHERE name = '' OR '1'='1'",
            argv: None,
            resolved_ips: None,
            service: Some("demo"),
            request: Some(RequestInfo {
                id: Some(format!("req_{idx}")),
                method: Some("GET".to_string()),
                route: Some("/users".to_string()),
                client_ip: Some("192.0.2.55".to_string()),
                user_agent: None,
            }),
            actor: Some(ActorInfo {
                user_id: Some("attacker_1".to_string()),
                role: None,
                tenant_id: None,
                agent_id: None,
            }),
            event_id: None,
            timestamp: Some("2026-12-04T12:00:05Z"),
        };
        let v = engine.check_request(&req);
        assert_eq!(v.action, Action::Block);
    }

    let events = engine.drain_events(100);
    let sqli_count = events
        .iter()
        .filter(|e| e.rule_id == "sql_injection")
        .count();
    let wave_count = events
        .iter()
        .filter(|e| e.rule_id == RULE_ATTACK_WAVE)
        .count();
    assert_eq!(sqli_count, 10);
    assert_eq!(
        wave_count, 1,
        "10 SQLi detections from same IP must emit exactly 1 wave event"
    );
}

#[test]
fn attack_wave_toml_rejects_invalid_values_and_state_bounds_memory() {
    assert!(parse_policy_toml("[attack_wave]\nthreshold = 0\n").is_err());
    assert!(parse_policy_toml("[attack_wave]\nwindow_secs = 0\n").is_err());
    assert!(parse_policy_toml("[attack_wave]\ncooldown_secs = 0\n").is_err());
    assert!(parse_policy_toml("[attack_wave]\nmode = \"redact\"\n").is_err());
    assert!(parse_policy_toml("[attack_wave]\nunknown_key = true\n").is_err());

    let mut cfg = Config::default();
    cfg.attack_wave.enabled = false;
    let engine = Engine::with_config(cfg);
    for i in 0..10_u64 {
        assert!(
            !engine
                .record_attack_wave_hit(&make_hit("203.0.113.99", "sql_injection", i * 10))
                .triggered
        );
    }
    assert_eq!(engine.buffered_events(), 0);
}
