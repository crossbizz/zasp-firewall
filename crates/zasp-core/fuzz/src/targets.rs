//! The four `zasp-core` fuzz target entrypoints (Task 2.8).
//!
//! Each target accepts arbitrary `&[u8]` byte streams and asserts structural invariants
//! (valid UTF-8 char boundaries, bounded spans, zero panics, zero config corruption).

use zasp_core::config::Config;
use zasp_core::detectors::path::detect_path_traversal;
use zasp_core::detectors::shell::detect_shell_injection;
use zasp_core::detectors::sql::detect_sql_injection;
use zasp_core::detectors::ssrf::detect_ssrf;
use zasp_core::engine::{CheckRequest, Engine, SinkKind};
use zasp_core::input::{url_decode, InputSet, InputSource};
use zasp_core::ip_classify::{is_blocked_hostname, is_blocked_ip, parse_ip};
use zasp_core::matcher::{candidate_variants, find_input_matches};
use zasp_core::shell_lexer::{tokenize as tokenize_shell, ShellDialect};
use zasp_core::sql_lexer::{tokenize as tokenize_sql, SqlDialect};

/// Split arbitrary fuzz bytes into up to `max_parts` lossy UTF-8 segments separated by NUL (`0x00`).
fn split_lossy_parts(data: &[u8], max_parts: usize) -> Vec<String> {
    let mut parts = Vec::new();
    for chunk in data.split(|&b| b == 0).take(max_parts) {
        parts.push(String::from_utf8_lossy(chunk).into_owned());
    }
    if parts.is_empty() {
        parts.push(String::new());
    }
    parts
}

/// Target 1: SQL tokenizer + `sql_injection` detector across Postgres, MySQL, SQLite, and Generic.
pub fn fuzz_sql_tokenizer(data: &[u8]) {
    let parts = split_lossy_parts(data, 4);
    let payload = &parts[0];

    for dialect in [
        SqlDialect::Postgres,
        SqlDialect::MySql,
        SqlDialect::Sqlite,
        SqlDialect::Generic,
    ] {
        let tokens = tokenize_sql(payload, dialect);
        for tok in &tokens {
            assert!(tok.start <= tok.end && tok.end <= payload.len());
            assert!(payload.is_char_boundary(tok.start));
            assert!(payload.is_char_boundary(tok.end));
            let _ = tok.text(payload);
        }
    }

    let mut inputs = InputSet::new();
    if parts.len() > 1 {
        for (i, part) in parts[1..].iter().enumerate() {
            inputs.add(InputSource::Query, format!("p{i}"), part.clone());
        }
    } else if !payload.is_empty() {
        let mid = payload.len() / 2;
        let split_at = (0..=mid)
            .rev()
            .find(|&idx| payload.is_char_boundary(idx))
            .unwrap_or(0);
        inputs.add(InputSource::Query, "q", &payload[split_at..]);
    }

    for dialect_name in [Some("postgres"), Some("mysql"), Some("sqlite"), None] {
        let _ = detect_sql_injection(&inputs, dialect_name, payload);
    }

    // Also probe templated SQL payloads embedding raw fuzz input directly.
    if let Some(first_input) = inputs.entries().first() {
        let embedded = format!("SELECT * FROM users WHERE name = '{}'", first_input.value);
        let _ = detect_sql_injection(&inputs, Some("postgres"), &embedded);
        let parameterized = "SELECT * FROM users WHERE name = $1 ORDER BY id DESC LIMIT 10";
        let _ = detect_sql_injection(&inputs, Some("postgres"), parameterized);
    }
}

/// Target 2: Shell tokenizer + `shell_injection` detector across POSIX, cmd, PowerShell, and argv.
pub fn fuzz_shell_tokenizer(data: &[u8]) {
    let parts = split_lossy_parts(data, 6);
    let payload = &parts[0];

    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Bash,
        ShellDialect::Cmd,
        ShellDialect::PowerShell,
        ShellDialect::Argv,
    ] {
        let tokens = tokenize_shell(payload, dialect);
        for tok in &tokens {
            assert!(tok.start <= tok.end && tok.end <= payload.len());
            assert!(payload.is_char_boundary(tok.start));
            assert!(payload.is_char_boundary(tok.end));
            let _ = tok.text(payload);
        }
    }

    let mut inputs = InputSet::new();
    if parts.len() > 1 {
        for (i, part) in parts[1..].iter().enumerate() {
            inputs.add(InputSource::Body, format!("arg{i}"), part.clone());
        }
    } else if !payload.is_empty() {
        inputs.add(InputSource::Query, "cmd", payload.clone());
    }

    for dialect_name in [
        Some("sh"),
        Some("bash"),
        Some("cmd"),
        Some("powershell"),
        Some("argv"),
        None,
    ] {
        let _ = detect_shell_injection(&inputs, dialect_name, payload, None);
    }

    let argv: Vec<String> = parts.clone();
    let _ = detect_shell_injection(&inputs, Some("argv"), payload, Some(&argv));
}

/// Target 3: Input matcher + `path_traversal` + `ssrf` URL/IP parser & address classifier.
pub fn fuzz_input_matcher(data: &[u8]) {
    let parts = split_lossy_parts(data, 6);
    let payload = &parts[0];

    let _ = url_decode(payload, false);
    let _ = url_decode(payload, true);
    let _ = candidate_variants(payload);

    let mut inputs = InputSet::new();
    if parts.len() > 1 {
        for (i, part) in parts[1..].iter().enumerate() {
            let source = match i % 4 {
                0 => InputSource::Query,
                1 => InputSource::Body,
                2 => InputSource::Header,
                _ => InputSource::Cookie,
            };
            inputs.add(source, format!("f{i}"), part.clone());
        }
    } else if !payload.is_empty() {
        inputs.add(InputSource::Query, "target", payload.clone());
    }
    // Also exercise JSON flattener on arbitrary fuzz bytes.
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
        inputs.add_json_value(InputSource::Body, "", &val);
    }

    let matches = find_input_matches(&inputs, payload);
    for m in &matches {
        assert!(m.start <= m.end && m.end <= payload.len());
        assert!(payload.is_char_boundary(m.start));
        assert!(payload.is_char_boundary(m.end));
        assert!(m.entry_index < inputs.entries().len());
    }

    // Path traversal across POSIX & Windows modes.
    let _ = detect_path_traversal(&inputs, Some("posix"), payload);
    let _ = detect_path_traversal(&inputs, Some("windows"), payload);
    let joined = format!("/var/data/uploads/{payload}");
    let _ = detect_path_traversal(&inputs, None, &joined);

    // IP classification & SSRF across URL, host, and resolved IP slices.
    if let Some(ip) = parse_ip(payload) {
        let _ = is_blocked_ip(ip);
    }
    let _ = is_blocked_hostname(payload);

    let resolved: Vec<String> = parts[1..].to_vec();
    for dialect in [Some("http"), Some("dns"), Some("tcp"), None] {
        let _ = detect_ssrf(&inputs, dialect, payload, Some(&resolved));
    }
}

/// Target 4: Config JSON parser + live config swap + policy evaluation across all sinks.
pub fn fuzz_config_parser(data: &[u8]) {
    let raw = String::from_utf8_lossy(data);
    let _ = Config::from_json(&raw);

    let engine = Engine::new();
    let baseline_version = engine.config().version;

    // Raw fuzz bytes as config JSON: must never panic, and invalid JSON must preserve state.
    let swap_res = engine.swap_config_json(&raw);
    if swap_res.is_err() {
        assert_eq!(engine.config().version, baseline_version);
    }

    // Mutated structured JSON template embedding fuzz slices into string fields.
    let parts = split_lossy_parts(data, 4);
    let mode_str = parts.first().map(String::as_str).unwrap_or("block");
    let rule_key = parts.get(1).map(String::as_str).unwrap_or("sql_injection");
    let route = parts.get(2).map(String::as_str).unwrap_or("/api/items");

    let escaped_mode = escape_json_str(mode_str);
    let escaped_rule = escape_json_str(rule_key);
    let escaped_route = escape_json_str(route);
    let version = data.first().copied().unwrap_or(1) as u64;
    let deadline_ms = data.get(1).copied().unwrap_or(10) as u64;
    let scan_bytes = data.get(2).copied().unwrap_or(64) as usize * 1024;
    let kill_switch = data.get(3).copied().unwrap_or(0) & 1 == 1;

    let structured = format!(
        r#"{{"schema":"zasp.firewall.config/v1","version":{version},"default_mode":{escaped_mode},"kill_switch":{kill_switch},"check_deadline_ms":{deadline_ms},"max_payload_scan_bytes":{scan_bytes},"rules":{{{escaped_rule}:{escaped_mode}}},"overrides":[{{"match":{{"route":{escaped_route},"rule_id":{escaped_rule}}},"mode":{escaped_mode}}}]}}"#
    );
    let _ = engine.swap_config_json(&structured);

    // Exercise policy evaluation across all four classic sink kinds under whatever config is active.
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "q", "' OR 1=1 --");
    inputs.add(InputSource::Query, "p", "../../etc/passwd");
    inputs.add(InputSource::Query, "u", "http://169.254.169.254/latest");
    inputs.add(InputSource::Query, "c", "foo; id");

    for (sink_kind, payload) in [
        (
            SinkKind::Sql,
            "SELECT * FROM users WHERE name = '' OR 1=1 --'",
        ),
        (SinkKind::Shell, "echo foo; id"),
        (SinkKind::Path, "/srv/uploads/../../etc/passwd"),
        (SinkKind::Ssrf, "http://169.254.169.254/latest/meta-data/"),
    ] {
        let req = CheckRequest {
            inputs: &inputs,
            sink_kind,
            sink_package: "fuzz",
            sink_operation: "exec",
            dialect: None,
            payload,
            argv: None,
            resolved_ips: None,
            service: Some("fuzz-svc"),
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        let _ = engine.check_request(&req);
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
