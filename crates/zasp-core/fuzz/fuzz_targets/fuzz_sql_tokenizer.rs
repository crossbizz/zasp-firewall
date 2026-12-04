//! Fuzz target 1: SQL tokenizer and `sql_injection` detector across Postgres/MySQL/SQLite.

use zasp_core_fuzz::runner::run_cli;
use zasp_core_fuzz::seeds::TargetKind;
use zasp_core_fuzz::targets::fuzz_sql_tokenizer;

fn main() {
    run_cli(TargetKind::Sql, fuzz_sql_tokenizer);
}
