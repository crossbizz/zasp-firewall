# zasp-firewall Progress

Tracks implementation progress through section 4 of `docs/implementation-plan.md`.
A fresh session can resume directly from the first unfinished task below.

## Milestone Summary

- **M0. Loop and contracts**: IN_PROGRESS (1 / 5 tasks completed — 20%)
- **M1–M9**: TODO

## Milestone M0: Loop and contracts

### Task 0.1 — Workspace, `justfile`, and CI matrix
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - Cargo workspace (`Cargo.toml`) with `crates/zasp-core` (`#![forbid(unsafe_code)]`, clippy `unwrap_used`/`expect_used`/`panic` denied, stub `Engine` and `Verdict`), `crates/zasp-py` (PyO3 `abi3-py310` bindings), and `crates/zasp-core-wasm` (`wasm-bindgen` bindings compiling for `wasm32-unknown-unknown`).
  - License policy in `deny.toml` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib).
  - Python package scaffold (`packages/python`) with `maturin` PEP 517 config, public API stubs, and smoke tests including native `_core` verification.
  - Node.js TypeScript package scaffold (`packages/node`) with strict TypeScript config, public API stubs, `register` entry, and `node:test` smoke tests.
  - Root `justfile` (`check`, `verify`, `release`) and `.github/workflows/ci.yml` covering Linux glibc (x64, arm64), Linux musl (x64, arm64), macOS (arm64, x64), Windows (x64, arm64), `wasm32-unknown-unknown`, and Cargo license checks.
- **Verification**: `just check` passed locally (Rust fmt/clippy/test, wasm32 check, Python ruff + pytest 4/4, Node typecheck + build + 3/3 tests). `evals/reports/latest.json` will be produced starting in Task 0.2.

### Task 0.2 — Evaluation runner, gate scripts, `baseline.json`, Gate 0 hygiene
- **Status**: TODO

### Task 0.3 — `spec/` JSON Schemas
- **Status**: TODO

### Task 0.4 — Mock Zasp server
- **Status**: TODO

### Task 0.5 — Corpus format, runner, and classic seed cases
- **Status**: TODO

## M0 Honesty Proofs

Pending completion of Tasks 0.2–0.5.

## Blocked

Items requiring a human reviewer or external resources (recorded per `AGENTS.md`):

1. **Required CI status check on `main` (M0 follow-up)**: After Milestone M0 merges, a repository admin must add the `ci` status check from `.github/workflows/ci.yml` (along with `protected-paths`) to the required status checks on `main`.
2. **Zasp existing private sensor ingest path specification (Task 6.2)**: Needed to build the existing-sensor-ingest exporter adapter; firewall-endpoint and local JSON-lines adapters can proceed independently.
3. **Test against a real Zasp deployment (Task 6.6)**: Requires a live Zasp deployment and manual verification checklist run by a person.
4. **Held-out corpus results (`crossbizz/zasp-firewall-heldout`)**: Runs in a separate private repository; a human operator supplies per-rule totals back to the agent.
5. **ONNX classifier thresholds (Task 5.4)**: Thresholds must be agreed by a human reviewer after initial measurement on the paraphrased-injection set.
