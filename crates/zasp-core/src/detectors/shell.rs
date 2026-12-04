//! Input-correlated shell injection detector (POSIX sh/bash, Windows cmd/PowerShell, and argv).
//!
//! Acts ONLY when a captured user input appears in the command or argument vector:
//! - Shell mode (`sh`, `bash`, `cmd`, `powershell`): blocks when user input breaks quoting,
//!   introduces operators/pipes/redirections/newlines/subshells/command substitutions/expansions,
//!   splits across multiple tokens, or injects an unquoted CLI option before `--`.
//! - Argv mode (`dialect = "argv"` or `argv` supplied): NEVER blocks on shell metacharacters
//!   in positional/data arguments. Blocks ONLY when user input controls the executable (`argv[0]`),
//!   injects a CLI option flag before `--`, or passes an injectable shell string to a shell
//!   interpreter (`sh -c`, `cmd /c`, `powershell -Command`).

use crate::input::InputSet;
use crate::matcher::{candidate_variants, find_input_matches, InputMatch};
use crate::shell_lexer::{tokenize, ShellDialect, ShellToken, ShellTokenKind};
use crate::verdict::InputMatchRef;

/// Rule identifier for shell/command injection.
pub const RULE_SHELL_INJECTION: &str = "shell_injection";

/// Analyze a shell command or argument vector against `inputs`.
pub fn detect_shell_injection(
    inputs: &InputSet,
    dialect: Option<&str>,
    payload: &str,
    argv: Option<&[String]>,
) -> Option<InputMatchRef> {
    if inputs.is_empty() {
        return None;
    }

    let parsed_dialect = ShellDialect::parse(dialect);
    if parsed_dialect == ShellDialect::Argv || argv.is_some() {
        if let Some(args) = argv {
            return detect_argv_injection(inputs, args);
        }
        // Fallback when dialect="argv" was requested without an explicit argv slice.
        let synthetic: Vec<String> = payload.split_whitespace().map(str::to_string).collect();
        return detect_argv_injection(inputs, &synthetic);
    }

    detect_shell_string_injection(inputs, parsed_dialect, payload)
}

fn detect_argv_injection(inputs: &InputSet, argv: &[String]) -> Option<InputMatchRef> {
    if argv.is_empty() {
        return None;
    }

    let exe = &argv[0];

    // 1. Check whether user input controls the executable (`argv[0]`).
    if let Some(matched) = check_executable_control(inputs, exe, &argv[1..]) {
        return Some(matched);
    }

    // 2. If `argv[0]` is a shell interpreter invoked with a command flag (`-c`, `/c`, `-Command`),
    //    analyze that command argument with the shell tokenizer!
    if let Some((shell_dialect, cmd_idx)) = find_shell_interpreter_command(argv) {
        if let Some(cmd_str) = argv.get(cmd_idx) {
            if let Some(found) = detect_shell_string_injection(inputs, shell_dialect, cmd_str) {
                return Some(found);
            }
        }
    }

    // 3. Check `argv[1..]` BEFORE `--` for user-injected CLI options (CWE-88).
    //    After `--`, every remaining element is positional data and NEVER blocked.
    for arg in &argv[1..] {
        if arg == "--" {
            break;
        }
        if !looks_like_cli_option(arg) {
            continue;
        }
        if let Some(matched) = match_option_start(inputs, arg) {
            return Some(matched);
        }
    }

    None
}

fn check_executable_control(
    inputs: &InputSet,
    exe: &str,
    rest_args: &[String],
) -> Option<InputMatchRef> {
    let exe_trimmed = exe.trim();
    if exe_trimmed.is_empty() {
        return None;
    }
    let exe_is_path_or_shell = exe_trimmed.contains('/')
        || exe_trimmed.contains('\\')
        || exe_trimmed.starts_with('.')
        || is_shell_binary(exe_trimmed);
    if !exe_is_path_or_shell {
        return None;
    }

    let matches = find_input_matches(inputs, exe_trimmed);
    for m in matches {
        let Some(entry) = inputs.entries().get(m.entry_index) else {
            continue;
        };
        // Avoid false positive if the exact same user input also appears innocently as a data arg.
        let also_in_data_arg = rest_args
            .iter()
            .any(|arg| arg != "-c" && arg != "/c" && arg.contains(&entry.value));
        if also_in_data_arg {
            continue;
        }
        return Some(InputMatchRef {
            source: entry.source,
            path: entry.path.clone(),
        });
    }
    None
}

fn find_shell_interpreter_command(argv: &[String]) -> Option<(ShellDialect, usize)> {
    let exe = argv.first()?;
    let base = executable_basename(exe);
    let dialect = match base.as_str() {
        "sh" | "dash" | "ash" | "csh" | "tcsh" | "fish" => ShellDialect::Sh,
        "bash" | "zsh" | "ksh" => ShellDialect::Bash,
        "cmd" | "cmd.exe" => ShellDialect::Cmd,
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => ShellDialect::PowerShell,
        _ => return None,
    };

    for (idx, arg) in argv.iter().enumerate().skip(1) {
        let lower = arg.to_ascii_lowercase();
        let is_cmd_flag = match dialect {
            ShellDialect::Sh | ShellDialect::Bash => {
                lower == "-c" || lower == "-lc" || lower == "-ec"
            }
            ShellDialect::Cmd => lower == "/c" || lower == "/k",
            ShellDialect::PowerShell => {
                lower == "-c" || lower == "-command" || lower == "-encodedcommand" || lower == "-e"
            }
            ShellDialect::Argv => false,
        };
        if is_cmd_flag && idx + 1 < argv.len() {
            return Some((dialect, idx + 1));
        }
    }
    None
}

fn is_shell_binary(exe: &str) -> bool {
    let base = executable_basename(exe);
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "dash"
            | "ash"
            | "zsh"
            | "ksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

fn executable_basename(exe: &str) -> String {
    exe.rsplit(['/', '\\'])
        .next()
        .unwrap_or(exe)
        .to_ascii_lowercase()
}

fn looks_like_cli_option(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'-' {
        return false;
    }
    if bytes[1] == b'-' {
        // `--foo` (not bare `--`)
        return bytes.get(2).is_some_and(u8::is_ascii_alphanumeric);
    }
    // `-x`, `-exec`, `-oProxyCommand=...` (excludes negative numbers like `-42`)
    bytes[1].is_ascii_alphabetic()
}

fn match_option_start(inputs: &InputSet, arg: &str) -> Option<InputMatchRef> {
    let arg_lower = arg.to_ascii_lowercase();
    for entry in inputs.entries() {
        for variant in candidate_variants(&entry.value) {
            let trimmed = variant.trim();
            if trimmed.len() < 2 || !trimmed.starts_with('-') {
                continue;
            }
            let v_lower = trimmed.to_ascii_lowercase();
            if arg_lower.starts_with(&v_lower) {
                return Some(InputMatchRef {
                    source: entry.source,
                    path: entry.path.clone(),
                });
            }
        }
    }
    None
}

fn detect_shell_string_injection(
    inputs: &InputSet,
    dialect: ShellDialect,
    payload: &str,
) -> Option<InputMatchRef> {
    let matches = find_input_matches(inputs, payload);
    if matches.is_empty() {
        return None;
    }

    let tokens = tokenize(payload, dialect);
    if tokens.is_empty() {
        return None;
    }

    for matched in matches {
        if is_shell_injection_match(&tokens, payload, matched) {
            if let Some(entry) = inputs.entries().get(matched.entry_index) {
                return Some(InputMatchRef {
                    source: entry.source,
                    path: entry.path.clone(),
                });
            }
        }
    }

    None
}

fn is_shell_injection_match(tokens: &[ShellToken], payload: &str, matched: InputMatch) -> bool {
    // Trim horizontal spaces/tabs ONLY; preserve `\n` and `\r` because they are shell separators!
    let (span_start, span_end) = trim_horizontal_ws(payload, matched.start, matched.end);
    if span_start >= span_end {
        return false;
    }

    let Some((first_idx, last_idx)) = overlapping_token_range(tokens, span_start, span_end) else {
        return false;
    };
    let slice = &tokens[first_idx..=last_idx];

    if slice.len() == 1 {
        return evaluate_single_shell_token(tokens, first_idx, payload, span_start, span_end);
    }

    evaluate_multi_shell_tokens(slice, span_start, span_end)
}

fn evaluate_single_shell_token(
    tokens: &[ShellToken],
    tok_idx: usize,
    payload: &str,
    span_start: usize,
    span_end: usize,
) -> bool {
    let tok = &tokens[tok_idx];
    match tok.kind {
        ShellTokenKind::Operator
        | ShellTokenKind::Redirect
        | ShellTokenKind::Newline
        | ShellTokenKind::Subshell
        | ShellTokenKind::UnclosedQuote => true,
        ShellTokenKind::Comment => span_start <= tok.start,
        ShellTokenKind::Word => {
            if tok.fully_single_quoted {
                return false;
            }
            // Block if the user-controlled span overlaps any active expansion/substitution
            // (`$(...)`, backticks, `$IFS`, `${...}`, `{a,b}`, `%VAR%`).
            if tok
                .expansions
                .iter()
                .any(|&(exp_start, exp_end)| span_start < exp_end && span_end > exp_start)
            {
                return true;
            }
            // Block unquoted user-controlled CLI option flag before `--` in the current command.
            if span_start == tok.start
                && !tok.starts_with_quote
                && !is_after_double_dash(tokens, tok_idx, payload)
                && looks_like_cli_option(tok.text(payload))
            {
                return true;
            }
            false
        }
    }
}

fn evaluate_multi_shell_tokens(slice: &[ShellToken], span_start: usize, span_end: usize) -> bool {
    // Any metacharacter token inside the user span is command/redirection/subshell injection.
    if slice.iter().any(|tok| {
        matches!(
            tok.kind,
            ShellTokenKind::Operator
                | ShellTokenKind::Redirect
                | ShellTokenKind::Newline
                | ShellTokenKind::Subshell
                | ShellTokenKind::UnclosedQuote
        )
    }) {
        return true;
    }
    if slice
        .iter()
        .any(|tok| tok.kind == ShellTokenKind::Comment && span_start <= tok.start)
    {
        return true;
    }
    // Quote breakout across multiple words
    let first = &slice[0];
    let last = &slice[slice.len() - 1];
    if (first.starts_with_quote && span_start > first.start)
        || (last.ends_with_quote && span_end < last.end)
    {
        return true;
    }
    // Active expansion inside any spanned word
    if slice.iter().any(|tok| {
        tok.expansions
            .iter()
            .any(|&(es, ee)| span_start < ee && span_end > es)
    }) {
        return true;
    }
    // Unquoted argument splitting (e.g., `--checkpoint-action=exec=sh shell.sh` -> 2 Words)
    span_start <= first.start && span_end >= last.end
}

fn is_after_double_dash(tokens: &[ShellToken], tok_idx: usize, payload: &str) -> bool {
    for tok in tokens[..tok_idx].iter().rev() {
        if matches!(tok.kind, ShellTokenKind::Operator | ShellTokenKind::Newline) {
            return false;
        }
        if tok.kind == ShellTokenKind::Word && tok.text(payload) == "--" {
            return true;
        }
    }
    false
}

fn trim_horizontal_ws(payload: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    let bytes = payload.as_bytes();
    while start < end && matches!(bytes.get(start), Some(b' ' | b'\t')) {
        start += 1;
    }
    while end > start && matches!(bytes.get(end - 1), Some(b' ' | b'\t')) {
        end -= 1;
    }
    (start, end)
}

fn overlapping_token_range(
    tokens: &[ShellToken],
    span_start: usize,
    span_end: usize,
) -> Option<(usize, usize)> {
    let mut first: Option<usize> = None;
    let mut last: Option<usize> = None;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.end <= span_start {
            continue;
        }
        if tok.start >= span_end {
            break;
        }
        if first.is_none() {
            first = Some(idx);
        }
        last = Some(idx);
    }
    match (first, last) {
        (Some(f), Some(l)) => Some((f, l)),
        _ => None,
    }
}
