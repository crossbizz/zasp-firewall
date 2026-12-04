//! Fast smoke tests exercising all four fuzz target surfaces (SQL tokenizer, shell tokenizer,
//! input matcher + path/SSRF parsers, and config JSON parser) on adversarial inputs.

use zasp_core::config::Config;
use zasp_core::detectors::path::detect_path_traversal;
use zasp_core::detectors::shell::detect_shell_injection;
use zasp_core::detectors::sql::detect_sql_injection;
use zasp_core::detectors::ssrf::detect_ssrf;
use zasp_core::engine::Engine;
use zasp_core::input::{url_decode, InputSet, InputSource};
use zasp_core::ip_classify::{is_blocked_hostname, is_blocked_ip, parse_ip};
use zasp_core::matcher::{candidate_variants, find_input_matches};
use zasp_core::shell_lexer::{tokenize as tokenize_shell, ShellDialect};
use zasp_core::sql_lexer::{tokenize as tokenize_sql, SqlDialect};

const ADVERSARIAL_INPUTS: &[&str] = &[
    "",
    "'",
    "\"",
    "`",
    "\\",
    "$$",
    "$unclosed",
    "/* nested /* comment",
    "SELECT '🔥' FROM \"é\" -- \u{202e}",
    "E'escaped \\' quote \\\\' AND 1=1",
    "echo $(id) `uname` | ; && || \n\r\n",
    "cmd /c dir &^%COMSPEC%",
    "../../%2e%2e%2f%252e%252e%252f\u{0000}etc/passwd",
    "\\\\server\\share\\..\\..\\Windows\\win.ini",
    "http://[::ffff:127.0.0.1]:8080/latest",
    "http://[64:ff9b::a9fe:a9fe]/",
    "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://user@127.0.0.1@example.com/",
    "gopher://127.0.0.1:6379/_INFO",
    "{\"schema\":\"zasp.firewall.config/v1\",\"version\":0}",
    "{\"default_mode\":\"bogus\",\"max_payload_scan_bytes\":0}",
    "[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
    "%2%ZZ%%%",
];

#[test]
fn fuzz_smoke_tokenizers_matcher_and_config_never_panic() {
    let engine = Engine::new();
    let baseline_ver = engine.config().version;

    for sample in ADVERSARIAL_INPUTS {
        for d in [
            SqlDialect::Postgres,
            SqlDialect::MySql,
            SqlDialect::Sqlite,
            SqlDialect::Generic,
        ] {
            for tok in tokenize_sql(sample, d) {
                assert!(tok.start <= tok.end && tok.end <= sample.len());
                assert!(sample.is_char_boundary(tok.start));
                assert!(sample.is_char_boundary(tok.end));
            }
        }

        for d in [
            ShellDialect::Sh,
            ShellDialect::Bash,
            ShellDialect::Cmd,
            ShellDialect::PowerShell,
            ShellDialect::Argv,
        ] {
            for tok in tokenize_shell(sample, d) {
                assert!(tok.start <= tok.end && tok.end <= sample.len());
                assert!(sample.is_char_boundary(tok.start));
                assert!(sample.is_char_boundary(tok.end));
            }
        }

        let _ = url_decode(sample, false);
        let _ = url_decode(sample, true);
        let _ = candidate_variants(sample);

        let mut inputs = InputSet::new();
        inputs.add(InputSource::Query, "q", *sample);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(sample) {
            inputs.add_json_value(InputSource::Body, "", &val);
        }
        for m in find_input_matches(&inputs, sample) {
            assert!(m.start <= m.end && m.end <= sample.len());
            assert!(sample.is_char_boundary(m.start));
            assert!(sample.is_char_boundary(m.end));
        }

        let _ = detect_sql_injection(&inputs, Some("postgres"), sample);
        let _ = detect_shell_injection(&inputs, Some("sh"), sample, None);
        let _ = detect_path_traversal(&inputs, Some("posix"), sample);
        let _ = detect_path_traversal(&inputs, Some("windows"), sample);
        if let Some(ip) = parse_ip(sample) {
            let _ = is_blocked_ip(ip);
        }
        let _ = is_blocked_hostname(sample);
        let _ = detect_ssrf(&inputs, Some("http"), sample, None);

        let _ = Config::from_json(sample);
        if engine.swap_config_json(sample).is_err() {
            assert_eq!(engine.config().version, baseline_ver);
        }
    }
}
