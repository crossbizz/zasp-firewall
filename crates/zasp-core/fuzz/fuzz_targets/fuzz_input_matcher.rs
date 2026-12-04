//! Fuzz target 3: Input matcher, `path_traversal`, and `ssrf` IP/URL parser & classifier.

use zasp_core_fuzz::runner::run_cli;
use zasp_core_fuzz::seeds::TargetKind;
use zasp_core_fuzz::targets::fuzz_input_matcher;

fn main() {
    run_cli(TargetKind::Matcher, fuzz_input_matcher);
}
