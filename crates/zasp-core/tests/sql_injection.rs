use serde::Deserialize;
use std::path::PathBuf;
use zasp_core::config::{Config, OverrideMatch, PolicyOverride, RuleMode};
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

fn load_sql_corpus() -> Result<Vec<CorpusCase>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("corpus")
        .join("classic")
        .join("sql_injection.jsonl");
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
fn corpus_sql_injection_meets_threshold_with_zero_false_positives() -> Result<(), String> {
    let cases = load_sql_corpus()?;
    assert!(cases.len() >= 50, "expected >= 50 SQLi corpus cases");

    let engine = Engine::new();
    let mut attacks_total = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_blocked = 0usize;
    let mut missed_attacks: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();

    for case in &cases {
        assert_eq!(case.rule, "sql_injection");
        assert_eq!(case.sink, "sql");
        let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
        let verdict = engine.check(&refs, SinkKind::Sql, case.dialect.as_deref(), &case.payload);
        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block {
                assert_eq!(verdict.rule_id.as_deref(), Some("sql_injection"));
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
        "missed SQLi attack cases ({attacks_blocked}/{attacks_total}): {missed_attacks:?}"
    );
    assert!(attacks_total >= 35);
    assert!(benign_total >= 15);
    Ok(())
}

#[test]
fn dialect_specific_edge_cases_and_policy_modes() {
    let engine = Engine::new();

    assert_eq!(
        engine
            .check(
                &["-42"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM ledger WHERE delta = -42"
            )
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check(
                &["1-1"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM ledger WHERE id = 1-1"
            )
            .action,
        Action::Block
    );

    assert_eq!(
        engine
            .check(
                &["$z$ OR 1=1 --"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM notes WHERE body = $z$$z$ OR 1=1 --$z$"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &["hello OR 1=1 --"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM notes WHERE body = $z$hello OR 1=1 --$z$"
            )
            .action,
        Action::Allow
    );

    assert_eq!(
        engine
            .check(
                &["] UNION SELECT 1 --"],
                SinkKind::Sql,
                Some("sqlite"),
                "SELECT [] UNION SELECT 1 --] FROM users"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &["display_name"],
                SinkKind::Sql,
                Some("sqlite"),
                "SELECT [display_name] FROM users"
            )
            .action,
        Action::Allow
    );

    assert_eq!(
        engine
            .check(
                &["%2527%2520OR%25201%253D1--"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE name = '' OR 1=1--'"
            )
            .action,
        Action::Block
    );

    assert_eq!(
        engine
            .check(
                &["' OR 1=1 --"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE tenant_id = $1 AND name = '' OR 1=1 --'"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &[" OR true"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT * FROM users WHERE tenant_id = $1 OR true"
            )
            .action,
        Action::Block
    );

    let mut cfg = Config {
        version: 3,
        ..Config::default()
    };
    cfg.set_rule_mode("sql_injection", RuleMode::Monitor);
    cfg.overrides.push(PolicyOverride {
        match_criteria: OverrideMatch {
            route: Some("/admin/raw".to_string()),
            method: None,
            rule_id: Some("sql_injection".to_string()),
            service: None,
            role: None,
            sink_package: None,
        },
        mode: RuleMode::Off,
    });
    let mon_engine = Engine::with_config(cfg);

    let mut inputs = InputSet::new();
    inputs.add(InputSource::Body, "filters.name", "' OR 1=1 --");
    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Sql,
        sink_package: "psycopg2",
        sink_operation: "cursor.execute",
        dialect: Some("postgres"),
        payload: "SELECT * FROM users WHERE name = '' OR 1=1 --'",
        argv: None,
        resolved_ips: None,
        service: Some("orders-api"),
        request: Some(zasp_core::event::RequestInfo {
            id: Some("req_1".to_string()),
            method: Some("POST".to_string()),
            route: Some("/orders".to_string()),
            client_ip: None,
            user_agent: None,
        }),
        actor: None,
        event_id: Some("evt-mon-1"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    let verdict = mon_engine.check_request(&req);
    assert_eq!(verdict.action, Action::Monitor);
    assert_eq!(verdict.rule_id.as_deref(), Some("sql_injection"));
    assert_eq!(mon_engine.buffered_events(), 1);

    let mut req_off = req;
    req_off.request = Some(zasp_core::event::RequestInfo {
        id: Some("req_2".to_string()),
        method: Some("POST".to_string()),
        route: Some("/admin/raw".to_string()),
        client_ip: None,
        user_agent: None,
    });
    let verdict_off = mon_engine.check_request(&req_off);
    assert_eq!(verdict_off.action, Action::Allow);
    assert_eq!(mon_engine.buffered_events(), 1);
}

#[test]
fn parameterized_orm_pagination_and_escape_do_not_false_positive() {
    let engine = Engine::new();

    // User input coincidentally matching static ORM LIMIT / OFFSET / ESCAPE clauses
    // in a parameterized query must never block.
    assert_eq!(
        engine
            .check(
                &["LIMIT 10"],
                SinkKind::Sql,
                Some("sqlite"),
                "SELECT a.department, COUNT(p.id) AS total FROM authors a LEFT JOIN posts p ON p.author_id = a.id WHERE a.department LIKE ? GROUP BY a.department ORDER BY total DESC LIMIT 10",
            )
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check(
                &["LIMIT 10 OFFSET 0"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT id, title FROM posts WHERE title ILIKE $1 ORDER BY id DESC LIMIT 10 OFFSET 0",
            )
            .action,
        Action::Allow
    );
    assert_eq!(
        engine
            .check(
                &["ESCAPE '\\'"],
                SinkKind::Sql,
                Some("sqlite"),
                "SELECT \"posts\".\"id\" FROM \"posts\" WHERE \"posts\".\"title\" LIKE ? ESCAPE '\\' LIMIT 10",
            )
            .action,
        Action::Allow
    );

    // Real LIMIT injection attacks MUST still block even when query contains a placeholder.
    assert_eq!(
        engine
            .check(
                &["10 OFFSET 0 UNION SELECT current_user, current_database()"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT id, name FROM items WHERE active = $1 LIMIT 10 OFFSET 0 UNION SELECT current_user, current_database()",
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &["10; DROP TABLE items; --"],
                SinkKind::Sql,
                Some("postgres"),
                "SELECT id, name FROM items WHERE active = $1 LIMIT 10; DROP TABLE items; --",
            )
            .action,
        Action::Block
    );
}
