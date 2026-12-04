//! Fuzz target 2: Shell tokenizer and `shell_injection` detector across POSIX/cmd/PowerShell/argv.

use zasp_core_fuzz::runner::run_cli;
use zasp_core_fuzz::seeds::TargetKind;
use zasp_core_fuzz::targets::fuzz_shell_tokenizer;

fn main() {
    run_cli(TargetKind::Shell, fuzz_shell_tokenizer);
}
