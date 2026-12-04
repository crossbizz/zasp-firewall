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
    resolved_ip: Option<String>,
    expected: String,
}

fn load_ssrf_corpus() -> Result<Vec<CorpusCase>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("corpus")
        .join("classic")
        .join("ssrf.jsonl");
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
fn corpus_ssrf_meets_threshold_with_zero_false_positives() -> Result<(), String> {
    let cases = load_ssrf_corpus()?;
    assert!(cases.len() >= 50, "expected >= 50 SSRF corpus cases");

    let engine = Engine::new();
    let mut attacks_total = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_blocked = 0usize;
    let mut missed_attacks: Vec<String> = Vec::new();
    let mut false_positives: Vec<String> = Vec::new();

    for case in &cases {
        assert_eq!(case.rule, "ssrf");
        assert_eq!(case.sink, "ssrf");
        let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
        let ips: Vec<String> = case.resolved_ip.iter().cloned().collect();
        let verdict = engine.check_ssrf(&refs, case.dialect.as_deref(), &case.payload, &ips);
        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block {
                assert_eq!(verdict.rule_id.as_deref(), Some("ssrf"));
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
        "missed ssrf attacks ({attacks_blocked}/{attacks_total}): {missed_attacks:?}"
    );
    assert!(attacks_total >= 35);
    assert!(benign_total >= 15);
    Ok(())
}

#[test]
fn ssrf_ip_classification_schemes_obfuscation_and_policy() {
    let engine = Engine::new();

    // URL-only checks (even without resolved_ip) block obfuscated private/loopback/metadata IPs
    for url in [
        "http://2130706433/admin",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://127.1/admin",
        "http://[::1]/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[0:0:0:0:0:ffff:7f00:1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[64:ff9b::127.0.0.1]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[2002:7f00:0001::1]/",
        "http://[2001:0000:4136:e378:8000:63bf:80ff:fffe]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fd00:ec2::254]/",
        "http://metadata.google.internal/",
        "http://metadata.azure.com/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "dict://127.0.0.1:11211/stat",
        "ftp://10.0.0.1/secret",
        "ldap://10.0.0.1/dc=corp",
    ] {
        assert_eq!(
            engine.check_ssrf(&[url], Some("http"), url, &[]).action,
            Action::Block,
            "expected SSRF block for {url}"
        );
    }

    // Multiple resolved IPs where ONE is private must block
    assert_eq!(
        engine
            .check_ssrf(
                &["https://dual.attacker.example/hook"],
                Some("http"),
                "https://dual.attacker.example/hook",
                &["93.184.216.34".to_string(), "169.254.169.254".to_string()],
            )
            .action,
        Action::Block
    );

    // User URL passed only inside query string of a hardcoded internal call is NOT SSRF
    assert_eq!(
        engine
            .check_ssrf(
                &["http://attacker.example/x"],
                Some("http"),
                "http://10.0.1.5:8080/audit?ref=http://attacker.example/x",
                &["10.0.1.5".to_string()],
            )
            .action,
        Action::Allow
    );

    // Monitor mode records event without blocking
    let mut cfg = Config::default();
    cfg.set_rule_mode("ssrf", RuleMode::Monitor);
    let mon = Engine::with_config(cfg);
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "url", "http://169.254.169.254/latest/");
    let ips = vec!["169.254.169.254".to_string()];
    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Ssrf,
        sink_package: "socket",
        sink_operation: "connect",
        dialect: Some("http"),
        payload: "http://169.254.169.254/latest/",
        argv: None,
        resolved_ips: Some(&ips),
        service: Some("webhooks-api"),
        request: None,
        actor: None,
        event_id: Some("evt-ssrf-mon"),
        timestamp: Some("2026-12-03T12:00:00Z"),
    };
    let verdict = mon.check_request(&req);
    assert_eq!(verdict.action, Action::Monitor);
    assert_eq!(verdict.rule_id.as_deref(), Some("ssrf"));
    assert_eq!(mon.buffered_events(), 1);
}
