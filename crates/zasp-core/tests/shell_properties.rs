//! Deterministic property tests for shell_injection never-block invariants.

use zasp_core::{Action, Engine, SinkKind};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn gen_shell_metachar_string(&mut self) -> String {
        const FRAGMENTS: &[&str] = &[
            ";",
            "|",
            "||",
            "&&",
            "&",
            "`",
            "$(",
            ")",
            "<(",
            ">(",
            ">",
            ">>",
            "<",
            "\n",
            "\r\n",
            "'",
            "\"",
            "\\",
            "$IFS",
            "${PATH}",
            "{a,b}",
            "id",
            "cat /etc/passwd",
            "hello",
            " ",
            "O'Brien",
            "--flag=1",
            "-exec",
        ];
        let count = 1 + self.next_usize(8);
        let mut out = String::new();
        for _ in 0..count {
            let idx = self.next_usize(FRAGMENTS.len());
            out.push_str(FRAGMENTS[idx]);
        }
        out
    }

    fn gen_safe_single_quote_interior(&mut self) -> String {
        const FRAGMENTS: &[&str] = &[
            ";",
            "|",
            "||",
            "&&",
            "&",
            "`id`",
            "$(whoami)",
            "<(id)",
            "> /tmp/x",
            "hello world",
            "O\"Brien",
            "$IFS",
            "${HOME}",
            "{cat,/etc/passwd}",
            "\\n",
            "foo/bar",
            "127.0.0.1",
            "report_2026.txt",
        ];
        let count = 1 + self.next_usize(6);
        let mut out = String::new();
        for _ in 0..count {
            let idx = self.next_usize(FRAGMENTS.len());
            out.push_str(FRAGMENTS[idx]);
        }
        out
    }
}

#[test]
fn property_argv_without_shell_never_blocks_on_data_metacharacters() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_c0de_2101_0001);

    for _ in 0..1_500 {
        let metachars = rng.gen_shell_metachar_string();

        // After `--`, even option-like strings and arbitrary metacharacters are positional data
        let argv_after_ddash = vec![
            "grep".to_string(),
            "-F".to_string(),
            "--".to_string(),
            metachars.clone(),
            "notes.txt".to_string(),
        ];
        assert_eq!(
            engine
                .check_shell_argv(&[metachars.as_str()], &argv_after_ddash, "")
                .action,
            Action::Allow,
            "argv after -- blocked on {metachars:?}"
        );

        // Prefixed non-option data argument with arbitrary metacharacters never blocks
        let prefixed = format!("val:{metachars}");
        let argv_data = vec!["echo".to_string(), prefixed.clone()];
        assert_eq!(
            engine
                .check_shell_argv(&[metachars.as_str()], &argv_data, "")
                .action,
            Action::Allow,
            "argv data argument blocked on {metachars:?}"
        );
    }
}

#[test]
fn property_properly_single_quoted_strings_never_break_shell_tokens() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_c0de_2101_0002);

    for _ in 0..1_500 {
        // Any string without single quotes inside '...' stays inside one literal Word token
        let safe_inner = rng.gen_safe_single_quote_interior();
        let cmd = format!("echo '{safe_inner}'");
        for dialect in ["sh", "bash"] {
            assert_eq!(
                engine
                    .check(&[safe_inner.as_str()], SinkKind::Shell, Some(dialect), &cmd)
                    .action,
                Action::Allow,
                "single-quoted safe string ({dialect}) blocked on {safe_inner:?}"
            );
        }

        // POSIX shlex.quote style escaping (' -> '"'"') also never breaks token boundaries
        let arbitrary = rng.gen_shell_metachar_string();
        let shlex_escaped = arbitrary.replace('\'', "'\"'\"'");
        let shlex_cmd = format!("printf '%s\\n' '{shlex_escaped}'");
        assert_eq!(
            engine
                .check(
                    &[arbitrary.as_str()],
                    SinkKind::Shell,
                    Some("bash"),
                    &shlex_cmd
                )
                .action,
            Action::Allow,
            "shlex-quoted string blocked on {arbitrary:?}"
        );
    }
}

#[test]
fn property_empty_inputs_never_block_shell_commands() {
    let engine = Engine::new();
    let cmds = [
        ("sh", "ls -la /var/log | grep error | wc -l"),
        ("bash", "echo $(date) && cat /etc/hostname > /tmp/host"),
        ("cmd", "dir C:\\ && whoami"),
        (
            "powershell",
            "Get-Process | Sort-Object CPU; Write-Host done",
        ),
    ];
    for (dialect, cmd) in cmds {
        assert_eq!(
            engine
                .check(&[], SinkKind::Shell, Some(dialect), cmd)
                .action,
            Action::Allow
        );
    }
}
