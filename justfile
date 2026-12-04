set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

python := if path_exists(".venv/bin/python") == "true" {
    ".venv/bin/python"
} else if path_exists(".venv/Scripts/python.exe") == "true" {
    ".venv/Scripts/python.exe"
} else if os_family() == "windows" {
    "python"
} else {
    "python3"
}

default:
    @just --list

# Fast check after every meaningful edit (under 20s)
check:
    {{python}} evals/runner.py --tier check --changed-only

# Full local verification before marking a task done (under 2 min)
verify:
    {{python}} evals/runner.py --tier verify

# Full CI release verification (under 15 min)
release:
    {{python}} evals/runner.py --tier release

# Fast smoke run across all 4 Rust fuzz targets
fuzz-smoke:
    cargo build --release --manifest-path crates/zasp-core/fuzz/Cargo.toml
    ./crates/zasp-core/fuzz/target/release/fuzz_sql_tokenizer --smoke
    ./crates/zasp-core/fuzz/target/release/fuzz_shell_tokenizer --smoke
    ./crates/zasp-core/fuzz/target/release/fuzz_input_matcher --smoke
    ./crates/zasp-core/fuzz/target/release/fuzz_config_parser --smoke
