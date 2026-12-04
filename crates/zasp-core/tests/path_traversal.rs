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

fn load_path_corpus() -> Result<Vec<CorpusCase>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("corpus")
        .join("classic")
        .join("path_traversal.jsonl");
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
fn corpus_path_traversal_meets_threshold_with_zero_false_positives() -> Result<(), String> {
    let cases = load_path_corpus()?;
    assert!(cases.len() >= 50, "expected >= 50 path_traversal cases");

    let engine = Engine::new();
    let mut attacks_total = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_blocked = 0usize;
    let mut missed_attacks: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();

    for case in &cases {
        assert_eq!(case.rule, "path_traversal");
        assert_eq!(case.sink, "path");
        let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
        let verdict = engine.check(
            &refs,
            SinkKind::Path,
            case.dialect.as_deref(),
            &case.payload,
        );
        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block {
                assert_eq!(verdict.rule_id.as_deref(), Some("path_traversal"));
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
        "missed path_traversal attacks ({attacks_blocked}/{attacks_total}): {missed_attacks:?}"
    );
    assert!(attacks_total >= 35);
    assert!(benign_total >= 15);
    Ok(())
}

#[test]
fn path_traversal_edge_cases_windows_unicode_prenormalized_and_policy() {
    let engine = Engine::new();

    // Windows device prefixes
    assert_eq!(
        engine
            .check(
                &[r"\\?\C:\Windows\System32\config\SAM"],
                SinkKind::Path,
                Some("windows"),
                r"\\?\C:\Windows\System32\config\SAM"
            )
            .action,
        Action::Block
    );
    assert_eq!(
        engine
            .check(
                &[r"\\.\PhysicalDrive0"],
                SinkKind::Path,
                Some("windows"),
                r"\\.\PhysicalDrive0"
            )
            .action,
        Action::Block
    );

    // Fullwidth Unicode slash and dot bypass
    assert_eq!(
        engine
            .check(
                &["\u{FF0E}\u{FF0E}\u{FF0F}\u{FF0E}\u{FF0E}\u{FF0F}etc/passwd"],
                SinkKind::Path,
                Some("posix"),
                "/srv/uploads/\u{FF0E}\u{FF0E}\u{FF0F}\u{FF0E}\u{FF0E}\u{FF0F}etc/passwd"
            )
            .action,
        Action::Block
    );

    // Overlong UTF-8 percent-encoded slash (%c0%af)
    assert_eq!(
        engine
            .check(
                &["..%c0%af..%c0%afetc/passwd"],
                SinkKind::Path,
                Some("posix"),
                "/srv/uploads/..%c0%af..%c0%afetc/passwd"
            )
            .action,
        Action::Block
    );

    // Pre-normalized path (e.g. Node path.join("/var/www/uploads", "../../../etc/passwd") -> "/etc/passwd")
    assert_eq!(
        engine
            .check(
                &["../../../etc/passwd"],
                SinkKind::Path,
                Some("posix"),
                "/etc/passwd"
            )
            .action,
        Action::Block
    );

    // Null-byte truncation even without `..`
    assert_eq!(
        engine
            .check(
                &["report.pdf\0.png"],
                SinkKind::Path,
                Some("posix"),
                "/srv/uploads/report.pdf\0.png"
            )
            .action,
        Action::Block
    );

    // Benign normalized path staying inside base directory
    assert_eq!(
        engine
            .check(
                &["reports/2025/../2026/q1.pdf"],
                SinkKind::Path,
                Some("posix"),
                "/srv/uploads/reports/2025/../2026/q1.pdf"
            )
            .action,
        Action::Allow
    );

    // Benign double dots inside filename
    assert_eq!(
        engine
            .check(
                &["foo..bar.txt"],
                SinkKind::Path,
                Some("posix"),
                "/srv/uploads/foo..bar.txt"
            )
            .action,
        Action::Allow
    );

    // Monitor mode records event without blocking
    let mut cfg = Config::default();
    cfg.set_rule_mode("path_traversal", RuleMode::Monitor);
    let mon = Engine::with_config(cfg);
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "file", "../../etc/passwd");
    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Path,
        sink_package: "builtins",
        sink_operation: "open",
        dialect: Some("posix"),
        payload: "/var/www/uploads/../../etc/passwd",
        argv: None,
        resolved_ips: None,
        service: Some("files-api"),
        request: None,
        actor: None,
        event_id: Some("evt-path-mon"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    let verdict = mon.check_request(&req);
    assert_eq!(verdict.action, Action::Monitor);
    assert_eq!(verdict.rule_id.as_deref(), Some("path_traversal"));
    assert_eq!(mon.buffered_events(), 1);
}
