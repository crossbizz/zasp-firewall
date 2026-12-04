//! Rust corpus evaluator used by Gate 5 cross-language parity checks.
//!
//! Reads a JSON array of corpus cases from stdin and prints a JSON array of
//! `{id, action, rule_id, redacted_text}` results to stdout.

use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use zasp_core::{Action, Engine, SinkKind};

#[derive(Debug, Deserialize)]
struct InputCase {
    id: String,
    sink: String,
    dialect: Option<String>,
    #[serde(default)]
    inputs: Vec<String>,
    payload: String,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    resolved_ip: Option<String>,
    #[serde(default)]
    resolved_ips: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct CaseOutput {
    id: String,
    action: &'static str,
    rule_id: Option<String>,
    redacted_text: Option<String>,
}

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Redact => "redact",
        Action::Block => "block",
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    let cases: Vec<InputCase> = serde_json::from_str(&raw)?;
    let engine = Engine::new();

    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let verdict = match SinkKind::parse(&case.sink) {
            Some(kind) => {
                let refs: Vec<&str> = case.inputs.iter().map(String::as_str).collect();
                if kind == SinkKind::Shell {
                    if let Some(argv) = &case.argv {
                        engine.check_shell_argv(&refs, argv, &case.payload)
                    } else {
                        engine.check(&refs, kind, case.dialect.as_deref(), &case.payload)
                    }
                } else if kind == SinkKind::Ssrf {
                    let mut ips = case.resolved_ips.unwrap_or_default();
                    if let Some(ip) = case.resolved_ip {
                        if !ip.is_empty() && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                    engine.check_ssrf(&refs, case.dialect.as_deref(), &case.payload, &ips)
                } else {
                    engine.check(&refs, kind, case.dialect.as_deref(), &case.payload)
                }
            }
            None => zasp_core::Verdict::allow(),
        };
        results.push(CaseOutput {
            id: case.id,
            action: action_to_str(verdict.action),
            rule_id: verdict.rule_id,
            redacted_text: verdict.redacted_text,
        });
    }

    println!("{}", serde_json::to_string(&results)?);
    Ok(())
}
