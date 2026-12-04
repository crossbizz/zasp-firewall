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
check: check-rust check-wasm check-python check-node

# Full local verification before marking a task done (under 2 min)
verify: check

# Full CI release verification (under 15 min)
release: verify

check-rust:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

check-wasm:
    cargo check --target wasm32-unknown-unknown -p zasp-core -p zasp-core-wasm

check-python:
    {{python}} -m ruff check packages/python
    {{python}} -m ruff format --check packages/python
    {{python}} -m pytest packages/python/tests -q

check-node:
    npm --prefix packages/node run typecheck
    npm --prefix packages/node test
