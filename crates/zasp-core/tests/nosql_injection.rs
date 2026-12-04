use serde::Deserialize;
use std::path::PathBuf;
use zasp_core::config::{Config, RuleMode};
use zasp_core::input::{InputSet, InputSource};
use zasp_core::{Action, CheckRequest, Engine, SinkKind};

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    rule: String,
    sink: String,
    dialect: Option<String>,
    inputs: Vec<String>,
    payload: String,
    expected: String,
}

fn load_nosql_corpus() -> Result<Vec<CorpusCase>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("corpus")
        .join("classic")
        .join("nosql_injection.jsonl");
    let raw = std::fs::read_to_string(&corpus_path)
        .map_err(|err| format!("failed to read {}: {err}", corpus_path.to_string_lossy()))?;
    let mut cases = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let case = serde_json::from_str::<CorpusCase>(trimmed)
            .map_err(|err| format!("invalid JSON on line {}: {err}", idx + 1))?;
        cases.push(case);
    }
    Ok(cases)
}

#[test]
fn corpus_nosql_injection_meets_threshold_with_zero_false_positives() -> Result<(), String> {
    let cases = load_nosql_corpus()?;
    assert!(cases.len() >= 50, "expected >= 50 nosql_injection cases");

    let engine = Engine::new();
    let mut attacks_total = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_blocked = 0usize;
    let mut missed_attacks: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();

    for case in &cases {
        assert_eq!(case.rule, "nosql_injection");
        assert_eq!(case.sink, "nosql");
        let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
        let verdict = engine.check(
            &refs,
            SinkKind::Nosql,
            case.dialect.as_deref(),
            &case.payload,
        );
        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block {
                assert_eq!(verdict.rule_id.as_deref(), Some("nosql_injection"));
                attacks_blocked += 1;
            } else {
                missed_attacks.push(case.id.clone());
            }
        } else {
            benign_total += 1;
            if verdict.action != Action::Allow {
                benign_blocked += 1;
                false_positives.push(case.id.clone());
            }
        }
    }

    assert_eq!(
        benign_blocked, 0,
        "false positives must be 0: {false_positives:?}"
    );
    assert!(
        missed_attacks.is_empty(),
        "missed nosql_injection attacks ({attacks_blocked}/{attacks_total}): {missed_attacks:?}"
    );
    assert!(attacks_total >= 35);
    assert!(benign_total >= 15);
    Ok(())
}

#[test]
fn nosql_structured_input_path_and_monitor_mode() {
    let engine = Engine::new();

    // Structured JSON body flattened into `body.password.$ne` with empty-string operator marker.
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Body, "username", "admin");
    inputs.add(InputSource::Body, "password.$ne", "$ne");
    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Nosql,
        sink_package: "pymongo",
        sink_operation: "collection.find_one",
        dialect: Some("mongodb"),
        payload: r#"{"username":"admin","password":{"$ne":""}}"#,
        argv: None,
        resolved_ips: None,
        service: Some("auth-api"),
        request: None,
        actor: None,
        event_id: Some("evt-nosql-1"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    let verdict = engine.check_request(&req);
    assert_eq!(verdict.action, Action::Block);
    assert_eq!(verdict.rule_id.as_deref(), Some("nosql_injection"));
    assert_eq!(
        verdict.input_source.as_ref().map(|s| s.path.as_str()),
        Some("password.$ne")
    );
    assert_eq!(engine.buffered_events(), 1);

    // Structured query bracket input `query.password[$gt]`
    let mut q_inputs = InputSet::new();
    q_inputs.add(InputSource::Query, "password[$gt]", "0");
    let q_req = CheckRequest {
        inputs: &q_inputs,
        sink_kind: SinkKind::Nosql,
        sink_package: "mongodb",
        sink_operation: "collection.findOne",
        dialect: Some("mongodb"),
        payload: r#"{"username":"admin","password":{"$gt":"0"}}"#,
        argv: None,
        resolved_ips: None,
        service: Some("auth-api"),
        request: None,
        actor: None,
        event_id: Some("evt-nosql-2"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    assert_eq!(engine.check_request(&q_req).action, Action::Block);

    // Monitor mode records event without blocking
    let mut cfg = Config::default();
    cfg.set_rule_mode("nosql_injection", RuleMode::Monitor);
    let mon = Engine::with_config(cfg);
    let mon_verdict = mon.check_request(&req);
    assert_eq!(mon_verdict.action, Action::Monitor);
    assert_eq!(mon_verdict.rule_id.as_deref(), Some("nosql_injection"));
    assert_eq!(mon.buffered_events(), 1);
}
