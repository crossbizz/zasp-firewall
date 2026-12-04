use zasp_core::config::{Config, OverrideMatch, PolicyOverride, ReportingMode, RuleMode};
use zasp_core::event::{
    ActorInfo, Event, EventBuffer, EventCategory, RequestInfo, Severity, SinkInfo,
};
use zasp_core::hash::sha256_hex;
use zasp_core::input::{InputSet, InputSource};
use zasp_core::{Action, Engine, SinkKind, Verdict};

fn make_event(id: &str, rule_id: &str) -> Event {
    Event::from_detection(
        id.to_string(),
        "2026-12-03T12:00:00Z".to_string(),
        rule_id.to_string(),
        EventCategory::Injection,
        Severity::Critical,
        Action::Block,
        1,
        SinkInfo::new("sql", "psycopg2", "cursor.execute", Some("postgres")),
        None,
        "SELECT 1",
        ReportingMode::MetadataOnly,
        None,
        None,
    )
}

#[test]
fn sha256_matches_nist_test_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn event_buffer_drops_oldest_and_counts_accurately() {
    let mut buf = EventBuffer::with_capacity(3);
    assert_eq!(buf.capacity(), 3);
    assert_eq!(buf.dropped_count(), 0);

    for i in 1..=5 {
        buf.push(make_event(&format!("evt-{i}"), "sql_injection"));
    }

    assert_eq!(buf.len(), 3);
    assert_eq!(buf.dropped_count(), 2);

    let drained = buf.drain(10);
    let ids: Vec<&str> = drained.iter().map(|e| e.event_id.as_str()).collect();
    assert_eq!(ids, vec!["evt-3", "evt-4", "evt-5"]);
    assert!(buf.is_empty());
    // Cumulative dropped count remains accurate after drain.
    assert_eq!(buf.dropped_count(), 2);

    // Pushing 4 more overflows capacity 3 by 1 -> total dropped becomes 3.
    for i in 6..=9 {
        buf.push(make_event(&format!("evt-{i}"), "sql_injection"));
    }
    assert_eq!(buf.dropped_count(), 3);
    let first_two = buf.drain(2);
    let first_ids: Vec<&str> = first_two.iter().map(|e| e.event_id.as_str()).collect();
    assert_eq!(first_ids, vec!["evt-7", "evt-8"]);
    assert_eq!(buf.len(), 1);
}

#[test]
fn engine_config_swap_updates_policy_and_rejects_invalid_config() {
    let engine = Engine::new();
    let initial = engine.config();
    assert!(initial.enabled);
    assert_eq!(initial.default_mode, RuleMode::Block);
    assert_eq!(
        initial.effective_mode("sql_injection", Some("/orders"), None, None, None),
        RuleMode::Block
    );

    let mut updated = Config {
        version: 7,
        default_mode: RuleMode::Monitor,
        ..Config::default()
    };
    updated.set_rule_mode("sql_injection", RuleMode::Block);
    updated.overrides.push(PolicyOverride {
        match_criteria: OverrideMatch {
            route: Some("/internal/reports".to_string()),
            method: None,
            rule_id: Some("sql_injection".to_string()),
            service: None,
            role: None,
            sink_package: None,
        },
        mode: RuleMode::Off,
    });

    let swapped_version = engine.swap_config(updated);
    assert_eq!(swapped_version, Ok(7));
    assert_eq!(engine.config().version, 7);
    assert_eq!(
        engine
            .config()
            .effective_mode("sql_injection", Some("/orders"), None, None, None),
        RuleMode::Block
    );
    assert_eq!(
        engine.config().effective_mode(
            "sql_injection",
            Some("/internal/reports"),
            None,
            None,
            None
        ),
        RuleMode::Off
    );

    // Invalid JSON must fail and keep previous version 7 intact.
    let err = engine.swap_config_json(r#"{"schema":"wrong/v0","version":99}"#);
    assert!(err.is_err());
    assert_eq!(engine.config().version, 7);
}

#[test]
fn input_set_tracks_sources_flattens_json_and_enforces_limits() {
    let mut inputs = InputSet::with_limits(4, 64);
    assert!(inputs.add(InputSource::Query, "q", "hello"));
    let body = serde_json::json!({
        "filters": {
            "name": "O'Brien",
            "tags": ["sql", "rust"]
        }
    });
    inputs.add_json_value(InputSource::Body, "", &body);
    assert_eq!(inputs.len(), 4);
    assert!(!inputs.is_truncated());

    // Fifth value exceeds max_values=4 and marks truncated.
    assert!(!inputs.add(InputSource::Header, "x-extra", "overflow"));
    assert!(inputs.is_truncated());

    let paths: Vec<(&str, &str)> = inputs
        .entries()
        .iter()
        .map(|e| (e.path.as_str(), e.value.as_str()))
        .collect();
    assert_eq!(
        paths,
        vec![
            ("q", "hello"),
            ("filters.name", "O'Brien"),
            ("filters.tags[0]", "sql"),
            ("filters.tags[1]", "rust"),
        ]
    );
}

#[test]
fn event_metadata_only_never_includes_evidence_or_raw_payload() {
    let secret_sql = "SELECT * FROM users WHERE ssn = '000-12-3456-CANARY' OR 1=1 --";
    let event = Event::from_detection(
        "evt-meta-1".to_string(),
        "2026-12-03T12:00:00Z".to_string(),
        "sql_injection".to_string(),
        EventCategory::Injection,
        Severity::Critical,
        Action::Block,
        2,
        SinkInfo::new("sql", "sqlite3", "cursor.execute", Some("sqlite")),
        None,
        secret_sql,
        ReportingMode::MetadataOnly,
        Some(RequestInfo {
            id: Some("req_1".to_string()),
            method: Some("POST".to_string()),
            route: Some("/users".to_string()),
            client_ip: None,
            user_agent: None,
        }),
        Some(ActorInfo {
            user_id: Some("usr_42".to_string()),
            role: Some("guest".to_string()),
            tenant_id: None,
            agent_id: None,
        }),
    );

    assert!(event.evidence.is_none());
    assert_eq!(event.payload.bytes, secret_sql.len());
    assert_eq!(event.payload.sha256, sha256_hex(secret_sql.as_bytes()));

    let encoded = serde_json::to_string(&event);
    assert!(encoded.is_ok());
    if let Ok(json) = encoded {
        assert!(!json.contains("000-12-3456-CANARY"));
        assert!(!json.contains("SELECT * FROM users"));
        assert!(!json.contains("\"evidence\""));
    }
}

#[test]
fn engine_buffers_recorded_events_and_drains_schema_valid_batch() {
    let cfg = Config {
        event_buffer_capacity: 2,
        ..Config::default()
    };
    let engine = Engine::with_config(cfg);

    engine.record_event(make_event("e1", "sql_injection"));
    engine.record_event(make_event("e2", "sql_injection"));
    engine.record_event(make_event("e3", "sql_injection"));

    assert_eq!(engine.buffered_events(), 2);
    assert_eq!(engine.dropped_events(), 1);

    let batch = engine.drain_event_batch("inst-1", 10);
    assert_eq!(batch.schema, "zasp.firewall.events/v1");
    assert_eq!(batch.instance_id, "inst-1");
    let ids: Vec<&str> = batch.events.iter().map(|e| e.event_id.as_str()).collect();
    assert_eq!(ids, vec!["e2", "e3"]);
    assert_eq!(engine.buffered_events(), 0);
}

#[test]
fn engine_default_check_still_returns_allow_for_unimplemented_detectors() {
    let engine = Engine::new();
    let v = engine.check(
        &["hello"],
        SinkKind::Sql,
        Some("postgres"),
        "SELECT * FROM users WHERE name = 'hello'",
    );
    assert_eq!(v, Verdict::allow());
    assert_eq!(v.action, Action::Allow);
}
