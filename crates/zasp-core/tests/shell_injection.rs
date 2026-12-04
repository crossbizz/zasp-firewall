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
    #[serde(default)]
    argv: Option<Vec<String>>,
    expected: String,
}

fn load_shell_corpus() -> Result<Vec<CorpusCase>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("corpus")
        .join("classic")
        .join("shell_injection.jsonl");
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
fn corpus_shell_injection_meets_threshold_with_zero_false_positives() -> Result<(), String> {
    let cases = load_shell_corpus()?;
    assert!(cases.len() >= 50, "expected >= 50 shell corpus cases");

    let engine = Engine::new();
    let mut attacks_total = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_blocked = 0usize;
    let mut missed_attacks: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();

    for case in &cases {
        assert_eq!(case.rule, "shell_injection");
        assert_eq!(case.sink, "shell");
        let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
        let verdict = if let Some(argv) = &case.argv {
            engine.check_shell_argv(&refs, argv, &case.payload)
        } else {
            engine.check(
                &refs,
                SinkKind::Shell,
                case.dialect.as_deref(),
                &case.payload,
            )
        };
        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block {
                assert_eq!(verdict.rule_id.as_deref(), Some("shell_injection"));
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
        "missed shell_injection attacks ({attacks_blocked}/{attacks_total}): {missed_attacks:?}"
    );
    assert!(attacks_total >= 35);
    assert!(benign_total >= 15);
    Ok(())
}

#[test]
fn shell_dialect_and_argv_edge_cases() {
    let engine = Engine::new();

    // Shell interpreter invoked via argv with user-controlled command string still checks shell syntax
    let argv_sh_attack = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "ping -c 1 127.0.0.1; id".to_string(),
    ];
    assert_eq!(
        engine
            .check_shell_argv(&["127.0.0.1; id"], &argv_sh_attack, "")
            .action,
        Action::Block
    );

    // Safe single word inside sh -c argv is allowed
    let argv_sh_safe = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "ping -c 1 8.8.8.8".to_string(),
    ];
    assert_eq!(
        engine
            .check_shell_argv(&["8.8.8.8"], &argv_sh_safe, "")
            .action,
        Action::Allow
    );

    // Single-quoted command substitution literal does NOT execute in POSIX sh
    assert_eq!(
        engine
            .check(
                &["$(whoami)"],
                SinkKind::Shell,
                Some("sh"),
                "echo '$(whoami)'"
            )
            .action,
        Action::Allow
    );

    // Double-quoted command substitution DOES execute in POSIX sh
    assert_eq!(
        engine
            .check(
                &["$(whoami)"],
                SinkKind::Shell,
                Some("sh"),
                "echo \"$(whoami)\""
            )
            .action,
        Action::Block
    );

    // Hardcoded substitution next to safe user input inside double quotes is allowed
    assert_eq!(
        engine
            .check(
                &["hello-world"],
                SinkKind::Shell,
                Some("bash"),
                "echo \"$(date) hello-world\""
            )
            .action,
        Action::Allow
    );

    // Option-looking user input AFTER `--` in argv is positional data, never blocked
    let argv_after_ddash = vec![
        "grep".to_string(),
        "-F".to_string(),
        "--".to_string(),
        "--upload-pack=id".to_string(),
        "notes.txt".to_string(),
    ];
    assert_eq!(
        engine
            .check_shell_argv(&["--upload-pack=id"], &argv_after_ddash, "")
            .action,
        Action::Allow
    );

    // Monitor mode records event without blocking
    let mut cfg = Config::default();
    cfg.set_rule_mode("shell_injection", RuleMode::Monitor);
    let mon = Engine::with_config(cfg);
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "host", "127.0.0.1; id");
    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Shell,
        sink_package: "subprocess",
        sink_operation: "run",
        dialect: Some("sh"),
        payload: "ping -c 1 127.0.0.1; id",
        argv: None,
        resolved_ips: None,
        service: Some("ops-api"),
        request: None,
        actor: None,
        event_id: Some("evt-sh-mon"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    let verdict = mon.check_request(&req);
    assert_eq!(verdict.action, Action::Monitor);
    assert_eq!(verdict.rule_id.as_deref(), Some("shell_injection"));
    assert_eq!(mon.buffered_events(), 1);
}
