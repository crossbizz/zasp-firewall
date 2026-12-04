# zasp-firewall Progress

Tracks implementation progress through section 4 of `docs/implementation-plan.md`.
A fresh session can resume directly from the first unfinished task below.

## Milestone Summary

- **M0. Loop and contracts**: IN_PROGRESS (4 / 5 tasks completed — 80%)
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
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - Evaluation runner `evals/runner.py` supporting `--tier check|verify|release|heldout`, `--changed-only`, `--corpus-dir`, `--report`, writing concise JSON reports to `evals/reports/latest.json` (with worst-5 failing case IDs).
  - Shared gate helpers (`evals/gates/common.py`) and pure Gate 0 static/git checks (`evals/gates/g0_checks.py`): core safety scanner (`unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unsafe`, `std::{fs,net,thread,process,io}`), `thresholds.json` diff against `main`, skipped test scanner (Rust/Python/Node), and no-detector-logic-in-packages check.
  - All 7 gate scripts (`evals/gates/g0_hygiene.py` through `evals/gates/g6_standalone.py`) reading pass marks from `evals/thresholds.json`.
  - Initial `evals/baseline.json` (`test_count.total = 17`), root `ruff.toml`, unit tests in `evals/tests/`, and `justfile` wired to `evals/runner.py`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=17/17`); `g1_detection`–`g6_standalone` disabled per `evals/thresholds.json`.

### Task 0.3 — `spec/` JSON Schemas
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - Draft 2020-12 JSON Schemas in `spec/`: `events.v1.schema.json` (payload `bytes` + `sha256` default, opt-in 128-char `evidence` snippet, max 100 events), `heartbeat.v1.schema.json`, `inventory.v1.schema.json` (discovery for models, MCP servers/tools forbidding `args`/`arguments`/`env`, optional routes), and `config.v1.schema.json` (rules, overrides, MCP registry/roles, SSRF, blocked lists, reporting).
  - Shared validation helper `spec/validator.py` (enforcing `metadata_only` evidence prohibition on top of schema validation).
  - Automated tests (`spec/tests/test_schemas.py`) that validate every schema meta-definition, parse and validate all 4 literal JSON example blocks from `docs/zasp-platform-api-requirements.md`, verify forward compatibility for unknown fields, and reject invalid enums/oversized snippets/`metadata_only` evidence/MCP `args` leakage.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=27`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`).

### Task 0.4 — Mock Zasp server
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - Threaded stdlib HTTP mock Zasp platform server in `tools/mock_zasp/` (`canary.py`, `state.py`, `handler.py`, `server.py`, `__main__.py`):
    - Firewall endpoints: `POST /api/v1/firewall/events` (gzip + plain JSON, 256 KB limit, idempotency on `event_id`, partial-batch validation, `metadata_only` evidence rejection), `POST /api/v1/firewall/heartbeat`, `POST /api/v1/firewall/inventory`, `GET /api/v1/firewall/config` (`ETag` + `304 Not Modified`).
    - All five existing Zasp read endpoints: `GET /api/v1/guardrails/policy`, `GET /api/v1/mcp-registry`, `GET /api/v1/gateway/policy`, `GET /api/v1/policies`, `GET /api/v1/sensors/{id}/coverage`.
    - Fault injection (`FaultConfig` + `/_mock/faults`): `429` with `Retry-After`, `5xx`, slow responses (`delay_ms`), malformed bodies, countdown recovery.
    - Canary scanner (`CanaryScanner`): scans raw + decompressed bytes and URL for plain, URL-encoded, and base64 variants of SSN, card, API key, SQL literal, prompt, and custom canaries; rejects with `422 canary_detected` and records `canary_hits`.
  - Test suite (`tools/tests/test_mock_zasp.py`, 14 tests) covering 200, 202, 304, 401, 422 canary rejection (plain + gzip), 429, 503, slow response, malformed body, and `metadata_only` enforcement.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=41`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`).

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
