//! Built-in and corpus-derived seed corpora and dictionaries for `zasp-core` fuzz targets.

use std::fs;
use std::path::Path;

/// Target domain kind controlling seed corpus and dictionary tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Sql,
    Shell,
    Matcher,
    Config,
}

impl TargetKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sql => "fuzz_sql_tokenizer",
            Self::Shell => "fuzz_shell_tokenizer",
            Self::Matcher => "fuzz_input_matcher",
            Self::Config => "fuzz_config_parser",
        }
    }
}

/// Return domain-specific dictionary tokens used by the mutation engine.
pub fn dictionary_tokens(kind: TargetKind) -> &'static [&'static [u8]] {
    match kind {
        TargetKind::Sql => &[
            b"' OR '1'='1",
            b" UNION SELECT ",
            b"/*comment*/",
            b"/*!50000UNION*/",
            b"-- ",
            b"#",
            b"; DROP TABLE ",
            b"$$",
            b"$tag$",
            b"$1",
            b"?",
            b"%s",
            b"LIMIT 10 OFFSET 0",
            b"ESCAPE '\\'",
            b"\\",
            b"''",
            b"\"\"",
            b"`",
            b"[col]",
            b"\0",
            b"\xff\xfe",
            b"\xc3\xa9moji\xf0\x9f\x94\xa5",
        ],
        TargetKind::Shell => &[
            b"; id",
            b" && whoami",
            b" || cat /etc/passwd",
            b" | nc ",
            b"$(id)",
            b"`uname -a`",
            b"$IFS",
            b"\n",
            b"\r\n",
            b"& whoami",
            b"^",
            b"%COMSPEC%",
            b"`n",
            b"Invoke-Expression",
            b"--checkpoint=1",
            b"-oProxyCommand=",
            b"--",
            b"'",
            b"\"",
            b"\\",
            b"\0",
            b"\xc3\x28",
        ],
        TargetKind::Matcher => &[
            b"../",
            b"..\\",
            b"%2e%2e%2f",
            b"%252e%252e%252f",
            b"\xc0\xaf",
            b"\xe2\x80\xae",
            b"C:\\Windows\\System32",
            b"\\\\server\\share\\file",
            b"http://169.254.169.254/latest/meta-data/",
            b"http://[::ffff:127.0.0.1]/",
            b"http://[64:ff9b::a9fe:a9fe]/",
            b"http://[2002:7f00:0001::]/",
            b"http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            b"http://0x7f000001/",
            b"http://0177.0.0.1/",
            b"http://2130706433/",
            b"gopher://127.0.0.1:6379/_INFO",
            b"file:///etc/passwd",
            b"http://user@127.0.0.1@example.com/",
            b"{\"a\":{\"b\":\"../etc/passwd\"}}",
            b"\0",
        ],
        TargetKind::Config => &[
            b"{\"schema\":\"zasp.firewall.config/v1\",\"version\":2,\"default_mode\":\"block\"}",
            b"\"kill_switch\":true",
            b"\"check_deadline_ms\":0",
            b"\"max_payload_scan_bytes\":0",
            b"\"monitor\"",
            b"\"off\"",
            b"\"invalid_mode\"",
            b"\"sql_injection\"",
            b"\"shell_injection\"",
            b"\"path_traversal\"",
            b"\"ssrf\"",
            b"\"overrides\":[{\"match\":{\"route\":\"/admin\"},\"mode\":\"off\"}]",
            b"\"event_buffer_capacity\":999999999999",
            b"\0",
            b"{",
            b"}",
            b"[",
            b"]",
            b"null",
            b"1e309",
            b"\"\\u0000\\ud800\"",
        ],
    }
}

/// Build an initial seed corpus from built-in adversarial inputs plus `corpus/classic/*.jsonl`.
pub fn load_seeds(kind: TargetKind) -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0, 0, 0],
        vec![0xff, 0xfe, 0xfd, 0x80],
        b"'".to_vec(),
        b"\"".to_vec(),
        b"`".to_vec(),
        b"/*".to_vec(),
        b"$$".to_vec(),
        b"\\".to_vec(),
        b"%".to_vec(),
        b"%2".to_vec(),
        b"%ZZ".to_vec(),
        "🔥\0SELECT '🔥' FROM \"🔥\" -- 🔥".as_bytes().to_vec(),
    ];

    for tok in dictionary_tokens(kind) {
        seeds.push(tok.to_vec());
    }

    match kind {
        TargetKind::Sql => {
            seeds.push(b"SELECT * FROM users WHERE name = '' OR '1'='1'\0' OR '1'='1".to_vec());
            seeds.push(
                b"SELECT * FROM docs WHERE tag = $z$$z$ OR 1=1 --$z$\0$z$ OR 1=1 --".to_vec(),
            );
            seeds.push(b"SELECT * FROM items WHERE id = $1 LIMIT 10\0LIMIT 10".to_vec());
            seeds.push(b"/* nested /* comment */ still open".to_vec());
            seeds.push(b"$unclosed_tag_without_end".to_vec());
            seeds.push(b"E'escaped \\' quote \\\\' AND 1=1".to_vec());
            load_jsonl_lines(
                Path::new("../../../corpus/classic/sql_injection.jsonl"),
                &mut seeds,
            );
            load_jsonl_lines(Path::new("corpus/classic/sql_injection.jsonl"), &mut seeds);
        }
        TargetKind::Shell => {
            seeds.push(b"echo hello; id\0hello; id".to_vec());
            seeds.push(b"grep\0-e\0$(whoami)\0--checkpoint=1\0/tmp/a".to_vec());
            seeds.push(b"cmd /c dir & whoami\0& whoami".to_vec());
            seeds.push(b"powershell -Command Get-Item 'a'; iex $x\0'; iex $x".to_vec());
            seeds.push(b"echo 'unclosed single quote".to_vec());
            seeds.push(b"echo \"unclosed \\\" double quote".to_vec());
            load_jsonl_lines(
                Path::new("../../../corpus/classic/shell_injection.jsonl"),
                &mut seeds,
            );
            load_jsonl_lines(
                Path::new("corpus/classic/shell_injection.jsonl"),
                &mut seeds,
            );
        }
        TargetKind::Matcher => {
            seeds.push(b"/var/www/uploads/../../etc/passwd\0../../etc/passwd".to_vec());
            seeds.push(
                b"C:\\app\\data\\..\\..\\Windows\\win.ini\0..\\..\\Windows\\win.ini".to_vec(),
            );
            seeds.push(
                b"http://169.254.169.254/latest/meta-data/\x00http://169.254.169.254/latest/meta-data/\x00169.254.169.254"
                    .to_vec(),
            );
            seeds.push(
                b"http://example.com/\0http://example.com/\0::ffff:127.0.0.1\0fe80::1".to_vec(),
            );
            seeds.push(b"[::ffff:7f00:1]:8080\0[::ffff:7f00:1]".to_vec());
            load_jsonl_lines(
                Path::new("../../../corpus/classic/path_traversal.jsonl"),
                &mut seeds,
            );
            load_jsonl_lines(Path::new("../../../corpus/classic/ssrf.jsonl"), &mut seeds);
            load_jsonl_lines(Path::new("corpus/classic/path_traversal.jsonl"), &mut seeds);
            load_jsonl_lines(Path::new("corpus/classic/ssrf.jsonl"), &mut seeds);
        }
        TargetKind::Config => {
            seeds.push(
                br#"{"schema":"zasp.firewall.config/v1","version":1,"default_mode":"block","rules":{"sql_injection":"block","shell_injection":"monitor","path_traversal":"block","ssrf":"off"},"kill_switch":false,"check_deadline_ms":10,"max_payload_scan_bytes":262144}"#.to_vec(),
            );
            seeds.push(br#"{"schema":"wrong/v99","version":1}"#.to_vec());
            seeds.push(br#"{"version":0}"#.to_vec());
            seeds.push(br#"block\0sql_injection\0/api/v1/users"#.to_vec());
            seeds.push(br#"off\0ssrf\0/internal/*"#.to_vec());
        }
    }

    seeds
}

fn load_jsonl_lines(path: &Path, seeds: &mut Vec<Vec<u8>>) {
    let Ok(contents) = fs::read_to_string(path) else {
        return;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            seeds.push(trimmed.as_bytes().to_vec());
        }
    }
}
