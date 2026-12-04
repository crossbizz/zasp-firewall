//! Fuzz target 4: Config JSON parser, live config swap, and multi-sink policy evaluation.

use zasp_core_fuzz::runner::run_cli;
use zasp_core_fuzz::seeds::TargetKind;
use zasp_core_fuzz::targets::fuzz_config_parser;

fn main() {
    run_cli(TargetKind::Config, fuzz_config_parser);
}
