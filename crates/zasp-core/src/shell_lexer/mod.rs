//! Dialect-aware, panic-free shell tokenizer for POSIX `sh`/`bash`, Windows `cmd`, and PowerShell.

mod scanners;

use scanners::{scan_word, try_scan_operator_or_redirect};

/// Shell syntax dialect used when tokenizing a command string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellDialect {
    #[default]
    Sh,
    Bash,
    Cmd,
    PowerShell,
    Argv,
}

impl ShellDialect {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("bash" | "zsh" | "ksh") => Self::Bash,
            Some("cmd" | "cmd.exe" | "batch" | "bat" | "windows") => Self::Cmd,
            Some("powershell" | "pwsh" | "ps" | "ps1") => Self::PowerShell,
            Some("argv" | "exec_argv" | "execv" | "execve") => Self::Argv,
            _ => Self::Sh,
        }
    }

    pub fn is_posix(self) -> bool {
        matches!(self, Self::Sh | Self::Bash)
    }
}

/// Token classification produced by the shell lexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellTokenKind {
    Word,
    Operator,
    Redirect,
    Newline,
    Subshell,
    Comment,
    UnclosedQuote,
}

/// A single shell token referencing a byte span `[start, end)` in the input command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellToken {
    pub kind: ShellTokenKind,
    pub start: usize,
    pub end: usize,
    /// True when the entire word is built from safe literal single-quoted (or `shlex.quote`) parts.
    pub fully_single_quoted: bool,
    /// True when the token starts or ends with a quote delimiter.
    pub starts_with_quote: bool,
    pub ends_with_quote: bool,
    /// Byte spans of active command/variable/brace expansions inside this word.
    pub expansions: Vec<(usize, usize)>,
}

impl ShellToken {
    pub fn text<'a>(&self, payload: &'a str) -> &'a str {
        payload.get(self.start..self.end).unwrap_or("")
    }

    pub(crate) fn simple(kind: ShellTokenKind, start: usize, end: usize) -> Self {
        Self {
            kind,
            start,
            end,
            fully_single_quoted: false,
            starts_with_quote: false,
            ends_with_quote: false,
            expansions: Vec::new(),
        }
    }
}

/// Tokenize a shell command string without panicking on malformed or truncated inputs.
pub fn tokenize(input: &str, dialect: ShellDialect) -> Vec<ShellToken> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'\n' || b == b'\r' {
            let start = i;
            if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            tokens.push(ShellToken::simple(ShellTokenKind::Newline, start, i));
            continue;
        }
        if b == b'#' && dialect != ShellDialect::Cmd {
            let start = i;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            tokens.push(ShellToken::simple(ShellTokenKind::Comment, start, i));
            continue;
        }
        if let Some((kind, next_i)) = try_scan_operator_or_redirect(bytes, i, dialect) {
            tokens.push(ShellToken::simple(kind, i, next_i));
            i = next_i;
            continue;
        }
        if dialect.is_posix() && (b == b'(' || b == b')') {
            tokens.push(ShellToken::simple(ShellTokenKind::Subshell, i, i + 1));
            i += 1;
            continue;
        }
        let (tok, next_i) = scan_word(bytes, i, dialect);
        tokens.push(tok);
        i = next_i.max(i + 1);
    }

    tokens
}
