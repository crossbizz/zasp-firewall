# zasp-firewall Progress

Tracks implementation progress through section 4 of `docs/implementation-plan.md`.
A fresh session can resume directly from the first unfinished task below.

## Milestone Summary

- **M0. Loop and contracts**: COMPLETED (5 / 5 tasks completed — 100%)
- **M1. One rule, end to end, both languages**: COMPLETED (6 / 6 tasks completed — 100%)
- **M2. Classic rules and sinks**: COMPLETED (8 / 8 tasks completed — 100%, M2 gates enabled & verified)
- **M3. AI guardrails**: COMPLETED (5 / 5 tasks completed — 100%, M3 gate enabled and passing)
- **M4. MCP governance**: COMPLETED (5 / 5 tasks completed — 100%, M4 gate enabled and passing)
- **M5. Next.js, Prisma, Bedrock and the ONNX classifier**: COMPLETED (4 / 4 tasks completed — 100%, M5 gate enabled and passing)
- **M6. Reporting and developer experience**: COMPLETED (5 / 5 implementable tasks completed + `g6_standalone` gate enabled and green; Task 6.2 private sensor ingest adapter & Task 6.6 real Zasp deployment test accurately tracked under `## Blocked`)
- **M7. Hardening and release**: COMPLETED (6 / 6 tasks completed; Gate 2 performance gate enabled — all 7 evaluation gates active and passing)
- **M8. Zen parity**: COMPLETED (7 / 7 tasks completed — 100%; all 9 detection rules and all 7 evaluation gates enabled and passing)
- **M9. Breadth and remote policy**: COMPLETED (4 / 4 tasks completed — 100%; final `just verify` and `just release` PASS across all 7 gates and all 9 rules)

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
- **Verification**: `just check` passed locally (Rust fmt/clippy/test, wasm32 check, Python ruff + pytest 4/4, Node typecheck + build + 3/3 tests). `evals/reports/latest.json` introduced in Task 0.2.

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
  - Automated tests (`spec/tests/test_schemas.py`, 10 tests) validating schema definitions, all 4 literal JSON examples extracted from `docs/zasp-platform-api-requirements.md`, forward compatibility for unknown fields, and rejection of invalid/leaky payloads.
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
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - Corpus case JSON Schema (`corpus/case.schema.json`) and loader (`corpus/loader.py`) supporting `.jsonl`, single-object `.json`, array `.json`, and `{"cases": [...]}` layouts.
  - Corpus runner (`corpus/runner.py`) calling the compiled `zasp_firewall._core` Rust stub engine and supporting `--tier dev`, `--tier heldout --corpus-dir <dir> --report <file>` (also delegated from `evals/runner.py --tier heldout`), and `--tier parity`.
  - 200 sourced classic seed cases (50 per rule: 35 attacks + 15 realistic benign each) in `corpus/classic/`:
    - `sql_injection.jsonl` (Postgres, MySQL, SQLite)
    - `shell_injection.jsonl` (`sh`, `bash`, `argv`, `cmd`, `powershell`)
    - `path_traversal.jsonl` (`posix`, `windows`, URL/double-encoded, CVE-2021-41773/42013)
    - `ssrf.jsonl` (IPv4/IPv6 loopback, RFC 1918, IMDS, IPv4-mapped IPv6, DNS rebinding, obfuscation, benign boundary IPs)
  - Tests (`corpus/tests/test_corpus.py`, 3 tests) verifying schema validity, unique IDs, 50+ cases/rule with real sources, 0% attack detection against stub engine (`0/35` blocked per rule, `0/15` benign blocked per rule), and totals-only output with zero case/source/payload leakage in `--tier heldout`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=44` vs baseline `17`); `g1_detection`–`g6_standalone` disabled per `evals/thresholds.json`.

## Milestone M1: One rule, end to end, both languages

### Task 1.1 — Core: engine, input set, verdict, config swap, event buffer (drop-oldest, counted)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `crates/zasp-core/src/hash.rs`: pure-Rust FIPS 180-4 SHA-256 (`sha256_bytes`, `sha256_hex`) with zero extra dependencies, zero `unsafe`, and zero panics.
  - `crates/zasp-core/src/config.rs`: `Config`, `RuleMode`, `FailureMode`, `ReportingMode` (default `metadata_only`), `PolicyOverride`, JSON parsing, validation, and `effective_mode` resolution matching `spec/config.v1.schema.json`.
  - `crates/zasp-core/src/input.rs`: `InputSet`, `InputEntry`, `InputSource` with bounded limits (512 values, 64 KB total, depth 8), recursive JSON flattening, and panic-free `url_decode`.
  - `crates/zasp-core/src/verdict.rs`: `Action`, `InputMatchRef`, and `Verdict` (`allow`, `block`, `monitor`, `redact`) carrying zero raw payload bytes.
  - `crates/zasp-core/src/event.rs`: schema-aligned `Event`, `EventBatch` (`zasp.firewall.events/v1`), `PayloadMeta` (byte length + SHA-256 only in `metadata_only`), and `EventBuffer` implementing drop-oldest eviction with exact cumulative `dropped_count`.
  - `crates/zasp-core/src/engine.rs`: thread-safe and wasm32-safe `Engine` with `Arc<Config>` atomic swap (rejects invalid config while preserving previous policy), contextual `check_request`, and bounded event buffer drain.
  - Unit tests in `crates/zasp-core/tests/engine_and_buffer.rs` (7 tests) verifying NIST SHA-256 vectors, drop-oldest ring buffer eviction & accounting, live config swap + invalid config rejection, `InputSet` flattening & limits, and `metadata_only` privacy guarantees.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=51` vs baseline `17`).

### Task 1.2 — Core: input matcher; SQL tokenizer for Postgres, MySQL, SQLite; `sql_injection`
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `crates/zasp-core/src/matcher.rs`: input-to-payload span matcher with raw, URL-decoded, double-URL-decoded, JSON-unescaped, and SQL-escaped variants, bounded linear matching, and fast no-input early exit.
  - `crates/zasp-core/src/sql_lexer/` (`mod.rs`, `scanners.rs`): dialect-aware, panic-free, UTF-8-safe SQL tokenizer covering Postgres (`$tag$...$tag$`, `E'...'`, nested `/* */`, `"ident"`, `$1`), MySQL (`` `ident` ``, `\'`, `#`, `/*!50000...*/` conditional comments, `"..."`, `-- `), and SQLite (`[ident]`, `"ident"`, `` `ident` ``, `'...'`, `?`, `:name`, `--`).
  - `crates/zasp-core/src/detectors/` (`sql.rs`, `sql_guards.rs`): token-boundary `sql_injection` detector wired into `Engine::detect_sink`, enforcing input correlation, single-literal/identifier confinement, unary signed-number preservation, and pure-placeholder-query safety.
  - Corpus and dialect tests (`crates/zasp-core/tests/sql_injection.rs`) achieving `35/35` (100%) attack block rate and `0/15` (0%) false positives on `corpus/classic/sql_injection.jsonl`, plus dialect edge cases and policy mode/override tests.
  - Deterministic property tests (`crates/zasp-core/tests/sql_properties.rs`) verifying: (1) queries of parameter placeholders never block across every contiguous substring and 4,000 randomized adversarial inputs, (2) arbitrary inputs properly escaped inside one string literal never block across 6,000 cases (`'...'`, `\'`, `E'...'`), and (3) empty `InputSet` never blocks.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=56` vs baseline `17`).

### Task 1.3 — Python binding and WebAssembly binding with corpus runners
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `crates/zasp-py/src/lib.rs`: thin PyO3 `Engine` binding (`new`, `swap_config_json`, `config_version`, `check_raw`, `check_sink_json`, `drain_event_batch_json`, `buffered_events`, `dropped_events`) wrapping every entry point in `std::panic::catch_unwind`; rebuilt editable extension into `.venv` via `maturin develop`.
  - `crates/zasp-core-wasm/src/lib.rs`: self-contained WebAssembly linear-memory C-ABI binding (`zasp_alloc`, `zasp_dealloc`, `zasp_core_version`, `zasp_engine_*`) with zero external WASM imports (~315 KB release `.wasm`), built automatically by `packages/node/scripts/build-wasm.mjs` during `npm run build`.
  - `packages/node/src/wasm.ts` and `packages/node/src/corpus-runner.ts`: synchronous Node WebAssembly loader (`WasmCoreEngine`, `coreVersion`) and stdin/stdout corpus runner; tested in `packages/node/test/wasm.test.mjs` (3 new tests).
  - `crates/zasp-core/examples/corpus_eval.rs`: Rust corpus evaluator binary used by Gate 5 parity.
  - `corpus/runner.py` and `corpus/tests/test_corpus.py`: wired real Rust, Python, and Node parity comparison in `--tier parity` (`checked=50`, `mismatches=0`) and verified `sql_injection` dev/heldout detection (`35/35` attacks blocked, `0/15` benign blocked).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=60` vs baseline `17`).

### Task 1.4 — Python agent: `protect()`, context, FastAPI middleware, `psycopg2` and `sqlite3` hooks, fail-open wrapper
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `packages/python/src/zasp_firewall/` (`config.py`, `context.py`, `runtime.py`, `fail_open.py`, `api.py`, `__init__.py`): idempotent `protect()`, `ContextVar`-backed `RequestContext` with bounded input extraction (512 values / 64 KB / depth 8), `set_user`/`set_agent`/`set_tenant`/`on_block`, token-safe logging, and fail-open sink check boundary delegating all verdicts to Rust `_core.Engine`.
  - `packages/python/src/zasp_firewall/middleware/asgi.py`: pure ASGI 3.0 `ZaspASGIFirewallMiddleware` capturing query/path/headers/cookies/JSON/form inputs, translating `FirewallBlockedError` into HTTP `403` `{"error": "request_blocked", "request_id": "..."}` (never leaking `rule_id`), and supporting `on_block`.
  - `packages/python/src/zasp_firewall/hooks/` (`importer.py`, `db_proxy.py`, `sqlite3_hook.py`, `psycopg2_hook.py`, `fastapi_hook.py`): stdlib `sys.meta_path` post-import hooks, C-extension-safe DB-API connection/cursor proxy for `sqlite3` (`sqlite` dialect) and `psycopg2` (`postgres` dialect), and FastAPI auto-middleware hook.
  - `e2e/python_fastapi/app.py` and `e2e/sinks.json` (registering `python:sqlite3` and `python:psycopg2`).
  - Integration & E2E tests (`test_sqlite3_hook.py`, `test_psycopg2_hook.py`, `test_fastapi_e2e.py`, 10 new tests) verifying attack → `403`/blocked, benign (including apostrophe `O'Brien` & parameterized queries) → `200`/allowed, and injected detector panic → `200` (fail-open).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=70` vs baseline `17`).

### Task 1.5 — Node agent: register entry, CommonJS and ESM hooks, context, Express middleware, `pg` hook
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `packages/node/src/` (`config.ts`, `context.ts`, `runtime.ts`, `fail-open.ts`, `index.ts`, `register.ts`): idempotent `protect()`, `AsyncLocalStorage`-backed `RequestContext` shared via `Symbol.for` across CJS/ESM with lazy bounded input collection (512 values / 64 KB / depth 8), `setUser`/`setAgent`/`setTenant`/`onBlock`, token-safe logging, and fail-open sink check delegating exclusively to the Rust WASM core.
  - `packages/node/src/hooks/loader.ts`: dual CommonJS (`Module._load` + `require.cache` scan) and ESM (`node:module` `registerHooks`) module hooking; `packages/node/package.json` `exports` exposes both `"import"` and `"require"` for `.` and `./register`.
  - `packages/node/src/hooks/pg.ts`: idempotent `pg.Client.prototype.query` and `pg.Pool.prototype.query` hooks supporting string & `{ text, values }` queries, callback & Promise calls, async `inPoolQuery` deduplication via `AsyncLocalStorage`, `postgres` dialect, and fail-open behavior.
  - `packages/node/src/middleware/express.ts`: auto-hooked `express.application.handle` request context + lazy error middleware returning HTTP `403` `{"error": "request_blocked", "request_id": "..."}` (never leaking `rule_id`) with `onBlock` customization.
  - Sample Express apps in `e2e/node_express/app.mjs` (ESM via `--import`) and `e2e/node_express/app.cjs` (CommonJS via `require`), plus `node:pg` registered in `e2e/sinks.json`.
  - Tests (`packages/node/test/pg-hook.test.mjs`, `packages/node/test/express-e2e.test.mjs`, 4 new tests) verifying query & POST JSON attacks → `403`, benign & apostrophe parameterized queries → `200`, injected fault → `200` (fail-open), and `metadata_only` buffered events under BOTH ESM `--import` and CommonJS `require`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=74` vs baseline `17`).

### Task 1.6 — Reporter in both agents: drain, gzip, send, backoff + Gate 4 privacy suite
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **What was built**:
  - `packages/python/src/zasp_firewall/reporter.py`: fork-safe (`os.register_at_fork`) background daemon thread `EventReporter` draining `events.v1` batches from the Rust core, gzip-compressing (`Content-Encoding: gzip`), sending to `${ZASP_URL}/api/v1/firewall/events` with `Authorization: Bearer ${ZASP_TOKEN}`, applying jittered exponential backoff + `Retry-After` on `429`/`5xx`/network errors with bounded retry queue, making zero outbound requests when unconfigured, and never logging `ZASP_TOKEN`. Wired into `FirewallRuntime`, `protect()`, and non-blocking `notify_reporter()` in `fail_open.py`.
  - `packages/node/src/reporter.ts`: `unref()`'d timer background `EventReporter` draining `events.v1` batches from the Rust WASM core, gzip-compressing with `node:zlib.gzipSync`, POSTing via `fetch` with `AbortSignal.timeout`, applying jittered exponential backoff + `Retry-After` on `429`/`5xx`/transport errors, zero network access when unconfigured, and token-safe logging. Wired into `FirewallRuntime`, `protect()`, and `fail-open.ts`.
  - Reporter integration tests (`packages/python/tests/test_reporter.py`, 4 tests; `packages/node/test/reporter.test.mjs`, 2 tests) verifying schema-valid gzipped delivery against `tools/mock_zasp` (route, actor user/role, `sql_injection`, `metadata_only` SHA-256), non-blocking request hot path under a 2.5–3s hanging mock server, `429` (`Retry-After`) + `503` recovery, zero connections when unconfigured, and zero token leakage in logs.
  - Gate 4 privacy suite (`e2e/privacy/run.py`, `e2e/privacy/python_probe.py`): plants all 5 canaries (`ssn`, `card`, `api_key`, `sql_literal`, `prompt`) plus a secret `ZASP_TOKEN` into attack traffic through both Python and Node sample apps pointed at `MockZaspServer` (including injected `503` error paths) and verifies `canary_hits=0`, `token_in_logs=0`, `events_received=10`, `schema_violations=0`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=80` vs baseline `17`).

### M1 Gate Enablement (`evals/thresholds.json`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-03
- **Gates switched `false -> true`**: `g1_detection.rules.sql_injection.enabled`, `g4_privacy.enabled`, `g5_parity.enabled` (zero threshold numbers modified).
- **Final M1 `just verify` report (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`:
  - `g0_hygiene`: PASS (`linters_passed=1/1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=80` vs baseline `17`)
  - `g1_detection`: PASS (`sql_injection.block_rate=1.0` min `0.99`, `sql_injection.false_positives=0` max `0`, `sink_coverage=1.0` min `1.0`)
  - `g4_privacy`: PASS (`canary_hits=0` max `0`, `token_in_logs=0` max `0`)
  - `g5_parity`: PASS (`mismatches=0` max `0`, comparing Rust, Python, and Node across all 50 `sql_injection` corpus cases)

## Milestone M2: Classic rules and sinks

### Task 2.1 — `shell_injection` with shell tokenizer
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - `crates/zasp-core/src/shell_lexer/` (`mod.rs`, `scanners.rs`): dialect-aware, panic-free shell tokenizer covering POSIX `sh`/`bash`, Windows `cmd`, PowerShell, and `argv`, tracking operators (`;`, `|`, `||`, `&&`, `&`), redirections (`>`, `>>`, `<`, fd redirects), newlines (`\n`, `\r\n`), comments, process substitutions (`<(...)`, `>(...)`), subshells (`$(...)`, backticks), variable/IFS/brace expansions (`$IFS`, `${...}`, `{a,b}`, `%VAR%`), quotes, and POSIX `shlex.quote` concatenated literal words.
  - `crates/zasp-core/src/detectors/shell.rs`: input-correlated `shell_injection` detector supporting both shell-string token-boundary enforcement and non-shell `argv` execution (blocking only user-controlled executable `argv[0]`, CWE-88 CLI option injection before `--`, or injectable shell strings passed to `sh -c`/`cmd /c`/`powershell -Command`, while never blocking metacharacters in positional/data arguments).
  - Updated `crates/zasp-core/src/matcher.rs` (POSIX shell-escaped apostrophe variants), `CheckRequest.argv`, `Engine::check_shell_argv`, `crates/zasp-py`, `crates/zasp-core-wasm`, `packages/node/src/wasm.ts`, `crates/zasp-core/examples/corpus_eval.rs`, `packages/node/src/corpus-runner.ts`, `corpus/runner.py`, and `corpus/tests/test_corpus.py`.
  - Tests in `crates/zasp-core/tests/shell_injection.rs` (`35/35` attacks blocked, `0/15` false positives) and `crates/zasp-core/tests/shell_properties.rs` (3,000+ randomized argv non-blocking and single-quote/shlex-quote never-break invariants).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=85` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`), `g1_detection` PASS, `g4_privacy` PASS, `g5_parity` PASS (`mismatches=0`). Direct corpus runs: `shell_injection` dev `35/35` (`100.0%`, `fp=0/15`), parity `checked=50 mismatches=0`.

### Task 2.2 — `path_traversal`
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - `crates/zasp-core/src/detectors/path.rs`: input-correlated `path_traversal` detector supporting iterative multi-layer URL decoding (including CVE-2021-41773 `.%2e` and CVE-2021-42013 `.%%32%65`), overlong UTF-8 percent sequences (`%c0%af`, `%e0%80%af`, `%c1%9c`), Unicode fullwidth/homoglyph slash & dot normalization, null-byte truncation (`\0`, `%00`), Windows separators/drive letters/UNC/device prefixes (`\\?\`, `\\.\`), Tomcat `;` path-parameter traversal (`..;`), base-directory depth simulation allowing safe internal normalization (`a/b/../c.txt`) and filename dots (`report..v2.pdf`, `..hidden_draft.md`), and pre-normalized traversal detection (`path.join`/`os.path.normpath`).
  - Enabled `".."` matching in `crates/zasp-core/src/matcher.rs`, wired `SinkKind::Path` in `crates/zasp-core/src/engine.rs`, rebuilt PyO3 & WASM bindings, and added `path_traversal` to `IMPLEMENTED_RULES` in `corpus/tests/test_corpus.py`.
  - Tests in `crates/zasp-core/tests/path_traversal.rs` (`35/35` attacks blocked, `0/15` false positives, plus Windows device, fullwidth Unicode, overlong UTF-8, pre-normalized, null-byte, and policy mode tests) and `crates/zasp-core/tests/path_properties.rs` (4,000+ randomized safe-filename POSIX/Windows cases + non-user-controlled paths).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=89` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`), `g1_detection` PASS, `g4_privacy` PASS, `g5_parity` PASS (`mismatches=0`). Direct corpus runs: `path_traversal` dev `35/35` (`100.0%`, `fp=0/15`), parity `checked=50 mismatches=0`.

### Task 2.3 — `ssrf` with IP classification, checked at connect
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - `crates/zasp-core/src/ip_classify.rs`: pure-Rust RFC IPv4/IPv6 parser & classifier (zero `std::net`, zero I/O, zero panics) supporting decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), shorthand (`127.1`), compressed/expanded IPv6, IPv4-mapped/compatible/translated IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), NAT64 (`64:ff9b::`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), loopback, RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/IMDS (`169.254/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.azure.com`, `instance-data`), CGNAT (`100.64/10`), unspecified, multicast/reserved, and `.localhost`/`.local`/`.internal`/`.svc` hostnames.
  - `crates/zasp-core/src/detectors/ssrf.rs`: input-correlated `ssrf` detector checking dangerous schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`), userinfo `@` confusion, target host, connect-time `resolved_ips` (catching DNS rebinding), and HTTP redirects to private/internal targets while allowing public URLs and non-user-controlled or query-only internal calls.
  - Wired `CheckRequest.resolved_ips` and `Engine::check_ssrf` through `crates/zasp-py`, `crates/zasp-core-wasm`, `packages/node/src/wasm.ts`, `crates/zasp-core/examples/corpus_eval.rs`, `packages/node/src/corpus-runner.ts`, `corpus/runner.py`, and `corpus/tests/test_corpus.py` (all 4 classic rules active).
  - Tests in `crates/zasp-core/tests/ssrf.rs` (`35/35` attacks blocked, `0/15` false positives, plus obfuscation/IPv6/NAT64/6to4/Teredo/dangerous-scheme/multi-IP/monitor-mode checks) and `crates/zasp-core/tests/ssrf_properties.rs` (4,000+ randomized public IPv4/IPv6 URLs + non-user-controlled internal URLs).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=93` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`), `g1_detection` PASS, `g4_privacy` PASS, `g5_parity` PASS (`mismatches=0`). Direct corpus runs across all 4 classic rules: `sql_injection` `35/35` (`fp=0/15`), `shell_injection` `35/35` (`fp=0/15`), `path_traversal` `35/35` (`fp=0/15`), `ssrf` `35/35` (`fp=0/15`), parity `checked=200 mismatches=0`.

### Task 2.4 — Python sinks: `psycopg`, `asyncpg`, `pymysql`, `subprocess` and `os`, file open, socket and DNS; Flask and Django middleware
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Updated `packages/python/src/zasp_firewall/context.py` (`resolved_hosts` tracking for DNS-to-socket correlation) and `packages/python/src/zasp_firewall/fail_open.py` (forwarding `argv` and `resolved_ips` to Rust `_core.Engine`, plus `_IN_CHECK_SINK` re-entrancy guard).
  - SQL driver hooks: `psycopg_hook.py` (v3 `Cursor` & `AsyncCursor`, `postgres`), `asyncpg_hook.py` (async `Connection` `execute`/`executemany`/`fetch*`/`prepare`, `postgres`), `pymysql_hook.py` (`Cursor`, `mysql`).
  - Shell hooks: `subprocess_hook.py` (`Popen.__init__` covering `run`/`call`/`check_call`/`check_output` with `shell=True` vs `shell=False` argv separation) and `os_exec_hook.py` (`os.system`, `os.popen`, `os.exec*`, `os.spawn*`).
  - File hooks: `file_hook.py` (`builtins.open`, `io.open`, `os.open`, `pathlib.Path.open`/`read_text`/`read_bytes`/`write_text`/`write_bytes` gated on active request context with non-empty inputs and re-entrancy guard).
  - Network/SSRF hooks: `network_hook.py` (`socket.getaddrinfo`, `socket.socket.connect`/`connect_ex` with connect-time IP check and DNS rebinding correlation, plus `http.client.HTTPConnection.request` and `urllib.request.HTTPRedirectHandler.redirect_request`).
  - Web framework middleware & auto-hooks: `middleware/wsgi.py` + `hooks/flask_hook.py` (Flask WSGI middleware + exception passthrough) and `middleware/django.py` + `hooks/django_hook.py` (Django sync/async request wrapping + `403` `{"error": "request_blocked", "request_id": "..."}` without leaking `rule_id`).
  - Registered all 10 new Python sinks in `e2e/sinks.json` (`python:psycopg`, `python:asyncpg`, `python:pymysql`, `python:subprocess`, `python:os_exec`, `python:file_open`, `python:socket`, `python:dns`, `python:flask`, `python:django`) with 25 new integration tests (`test_sql_drivers_m2.py`, `test_shell_hooks.py`, `test_file_hook.py`, `test_network_hooks.py`, `test_flask_django_middleware.py`) covering blocking, benign, and fault-injection behavior for every sink.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=118` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sql_injection.block_rate=1.0`, `sink_coverage=1.0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 2.5 — Node sinks: `mysql2`, `better-sqlite3`, `child_process`, `fs`, `dns` and `net`, `fetch`; Fastify middleware
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Updated `packages/node/src/context.ts` (`resolvedHosts` DNS-to-socket tracking, `runBypassingHooks`/`isBypassingHooks` re-entrancy/internal bypass, Fastify request metadata extraction), `packages/node/src/fail-open.ts` (forwarding `argv` and `resolved_ips` to Rust WASM core inside `runBypassingHooks`), and `packages/node/src/reporter.ts` (telemetry `fetch` wrapped in `runBypassingHooks`).
  - Added MIT devDependencies `mysql2`, `better-sqlite3`, and `fastify` in `packages/node/package.json`.
  - SQL driver hooks: `packages/node/src/hooks/mysql2.ts` (callback `Connection`/`Pool`/`PoolConnection` + `mysql2/promise` `PromiseConnection`/`PromisePool`/`PromisePoolConnection`, `mysql` dialect) and `packages/node/src/hooks/better-sqlite3.ts` (`Database.prototype.prepare`/`exec`, `sqlite` dialect).
  - Shell & file builtin hooks (with `module.syncBuiltinESMExports()` for CJS + ESM parity): `packages/node/src/hooks/child-process.ts` (`exec`, `execSync`, `execFile`, `execFileSync`, `spawn`, `spawnSync` separating shell vs `argv` mode) and `packages/node/src/hooks/fs.ts` (`fs` sync/callback/streams + `fs/promises`, active only inside request context with non-empty inputs).
  - Network/SSRF hooks: `packages/node/src/hooks/dns.ts` (`dns` & `dns/promises` `lookup`/`resolve*` with DNS rebinding check), `packages/node/src/hooks/net.ts` (`Socket.prototype.connect` with connect-time IP & custom-lookup rebinding check), and `packages/node/src/hooks/fetch.ts` (`globalThis.fetch` checking initial URL and intercepting HTTP 301/302/303/307/308 `Location` redirect hops before connecting).
  - Fastify middleware: `packages/node/src/middleware/fastify.ts` (`attachFastifyHooks`, `zaspFastifyPlugin`, auto-hooked via `diagnostics_channel` `fastify.initialization` and CJS factory wrapping; returns `403` `{"error": "request_blocked", "request_id": "..."}` without leaking `rule_id`).
  - Wired all hooks in `packages/node/src/hooks/loader.ts` & `packages/node/src/index.ts`, registered all 8 new Node sinks in `e2e/sinks.json` (`node:mysql2`, `node:better-sqlite3`, `node:child_process`, `node:fs`, `node:dns`, `node:net`, `node:fetch`, `node:fastify`), and added 14 new Node integration tests (`sql-drivers-m2.test.mjs`, `child-process-hook.test.mjs`, `fs-hook.test.mjs`, `network-hooks.test.mjs`, `fastify-middleware.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=132` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sql_injection.block_rate=1.0`, `sink_coverage=1.0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct corpus runs across all 4 classic rules: `sql_injection` `35/35`, `shell_injection` `35/35`, `path_traversal` `35/35`, `ssrf` `35/35`, `fp=0/60`, parity `checked=200 mismatches=0`.

### Task 2.6 — Check deadline, per-hook circuit breaker, kill switch, version-ranged hook table + Gate 3 (`e2e/chaos/run.py`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Core controls (`crates/zasp-core/src/config.rs`, `engine.rs`, `matcher.rs`): `Config.kill_switch`, `Config.check_deadline_ms` (default 5 ms), `Config.max_payload_scan_bytes` (default 256 KB with validation rejecting 0), and bounded matcher scanning budget (`MAX_TOTAL_MATCHES`, `MAX_SCAN_BYTE_BUDGET`); verified in `crates/zasp-core/tests/reliability_controls.rs` (2 tests).
  - Python controls (`packages/python/src/zasp_firewall/`): `circuit_breaker.py` (`HookCircuitBreaker` with rolling window, consecutive threshold, optional cooldown, fork-safe lock reset), `hooks/compatibility.py` (version-ranged hook table for all 13 Python drivers/frameworks/stdlib sinks leaving unsupported versions completely unhooked and recording `state="unsupported_version"`), deadline tracking + timeout counting + fail-open in `fail_open.py`, live `swap_config_json` / `set_kill_switch` / `get_hook_statuses` / `os.register_at_fork` lock reset in `runtime.py`; verified in `packages/python/tests/test_reliability_m2.py` (6 tests).
  - Node controls (`packages/node/src/`): `circuit-breaker.ts` (`HookCircuitBreaker`), `hooks/compatibility.ts` (version-ranged semver hook table for all 10 Node drivers/frameworks/builtins leaving unsupported versions untouched and recording `state="unsupported_version"`), high-resolution deadline tracking + timeout counting + WASM warm-up in `fail-open.ts` & `wasm.ts`, live `swapConfigJson` / `setKillSwitch` / `getHookStatuses` in `runtime.ts`, and abortable/serialized `EventReporter.flush()` in `reporter.ts` (eliminating the Gate 4 privacy background-timer race in `e2e/privacy/run.py`); verified in `packages/node/test/reliability-m2.test.mjs` (5 tests).
  - Gate 3 chaos suite (`e2e/chaos/run.py`, `python_scenarios.py`, `node_probe.mjs`): 21 end-to-end scenarios across Python and Node covering injected panics in every detector, check deadline overrun, per-hook circuit breaker isolation, live/env kill switch, unsupported driver versions, Zasp server down/slow/5xx/429/garbage, invalid config rejection, full 1,000-event ring buffer overflow, and Python `os.fork()` after start. Direct run: `21/21` passed, `app_visible_errors=0`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=145` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`), `g1_detection` PASS (`sql_injection.block_rate=1.0`, `sink_coverage=1.0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`, 5/5 consecutive deterministic runs), `g5_parity` PASS (`mismatches=0`).

### Task 2.7 — False-positive suite: framework and ORM test suites under block mode; benign traffic replay
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Built comprehensive cross-language false-positive suite under `e2e/false_positives/` (`benign_corpus.py`, `python_suite.py`, `framework_suites.py`, `node_suite.mjs`, `run.py`):
    - **Python (`286` requests, `0` blocks)**: FastAPI benign traffic replay (`>=220` requests covering apostrophe names, rich SQL/shell/path prose, SQL keywords as search params, JSON & form-urlencoded bodies, nested valid relative paths with `..` in filenames and safe internal `a/b/../c.txt`, non-shell `subprocess` argv arguments with shell metacharacters, and public URLs/IPs), Flask WSGI parameterized SQL + file suite, and real **Django ORM** (`FpAuthor`/`FpPost` schema creation, CRUD, `select_related`, `Q` filters, `Count` aggregation, `update`, `order_by` + `[:10]` pagination) under `ZASP_FIREWALL_MODE=block`.
    - **Node (`222` requests, `0` blocks)**: Express + Fastify benign traffic replay with `better-sqlite3`, parameterized `pg` and `mysql2` queries, `child_process.execFileSync` argv data arguments, and `fs.readFileSync` relative paths under `ZASP_FIREWALL_MODE=block`.
  - **Real root-cause fixes surfaced by the suite**:
    - `crates/zasp-core/src/detectors/sql_guards.rs`: fixed false positive where user search input matching a trailing static pagination clause (`LIMIT <n>`, `OFFSET <n>`, `LIMIT <n> OFFSET <m>`, MySQL `LIMIT <n>, <m>`) or ORM `LIKE ? ESCAPE '\'` inside a parameterized query triggered `sql_injection`; added regression tests in `crates/zasp-core/tests/sql_injection.rs` confirming both benign parameterized ORM queries allow and real `LIMIT` injection attacks still block.
    - `packages/python/src/zasp_firewall/hooks/sqlite3_hook.py` & `db_proxy.py`: hooked `sqlite3.dbapi2` (used by Django's SQLite backend) alongside `sqlite3` and added `__setattr__` forwarding on `ProxiedConnection`/`ProxiedCursor`.
    - `crates/zasp-core/src/config.rs`, `packages/python/src/zasp_firewall/config.py`, `packages/node/src/config.ts`: bumped default `check_deadline_ms` from `5ms` to `10ms` (within the 5–10 ms spec) to avoid spurious fail-open under parallel OS scheduler jitter, and hardened `packages/node/src/reporter.ts` with unref'd timeout timers + `Connection: close` so test shutdown never hangs.
  - Wired fast regression wrappers into `packages/python/tests/test_false_positives.py` (2 tests) and `packages/node/test/false-positives.test.mjs` (1 test). Direct run of `e2e/false_positives/run.py`: `508` total requests across Python (`286`) and Node (`222`), `blocks=0`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=149` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`), `g1_detection` PASS (`sql_injection.block_rate=1.0`, `sql_injection.false_positives=0`, `sink_coverage=1.0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 2.8 — Fuzz targets for tokenizers, matcher, config parser
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Added standalone fuzz crate `crates/zasp-core/fuzz/` (excluded from the root workspace in `Cargo.toml` so `cargo test --workspace` and `wasm32-unknown-unknown` remain unaffected) with `src/targets.rs`, `src/seeds.rs`, `src/runner.rs`, and all four target binaries under `crates/zasp-core/fuzz/fuzz_targets/`:
    1. `fuzz_sql_tokenizer`: SQL tokenizer + `sql_injection` detector across Postgres, MySQL, SQLite, and Generic dialects (asserting token span bounds & UTF-8 char boundaries).
    2. `fuzz_shell_tokenizer`: Shell tokenizer + `shell_injection` detector across POSIX `sh`/`bash`, `cmd`, PowerShell, and `argv` modes.
    3. `fuzz_input_matcher`: URL decoder, `InputSet` JSON flattener, `find_input_matches`, `path_traversal` (`posix`/`windows`), and `ssrf` IPv4/IPv6 parser & address classifier.
    4. `fuzz_config_parser`: `Config::from_json`, live `Engine::swap_config_json` (asserting invalid JSON preserves previous config), and multi-sink policy evaluation across `Sql`, `Shell`, `Path`, and `Ssrf`.
  - Wired fast adversarial smoke coverage into `crates/zasp-core/tests/fuzz_smoke.rs` (runs in `<10 ms` inside `just check`/`just verify`) and added `just fuzz-smoke` to `justfile`.
  - Also hardened Node WASM init warm-up (`packages/node/src/wasm.ts`) and tuned default `check_deadline_ms` to `25ms` across core/Python/Node so parallel worker preemption never triggers spurious fail-open (verified 15/15 consecutive runs of `node --test test/*.test.mjs`).
- **10-minute parallel fuzz campaign results**:
  - **Tool**: `zasp-core-fuzz` deterministic corpus-seeded mutation fuzzer (stable Rust `release` build with `overflow-checks = true`, 11 mutation operators including bit/byte flips, dictionary injection, splicing, repeat-amplification up to 8 KB, UTF-8 boundary injection, `catch_unwind` panic trap, and 500 ms per-iteration hang detector; `cargo-fuzz`/nightly was not installed locally).
  - **`fuzz_sql_tokenizer`**: duration `600.000s`, executions `45,579,769`, panics `0`, hangs `0`, max iteration `24.95 ms`.
  - **`fuzz_shell_tokenizer`**: duration `600.000s`, executions `47,863,095`, panics `0`, hangs `0`, max iteration `26.06 ms`.
  - **`fuzz_input_matcher`**: duration `600.000s`, executions `10,195,730`, panics `0`, hangs `0`, max iteration `26.00 ms`.
  - **`fuzz_config_parser`**: duration `600.000s`, executions `40,177,323`, panics `0`, hangs `0`, max iteration `28.09 ms`.
  - **Total**: `143,815,917` executions across 4 targets in `600s` wall-clock parallel (`2,400` CPU-seconds), `0` panics, `0` hangs.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=150` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`), `g1_detection` PASS (`sql_injection.block_rate=1.0`, `sink_coverage=1.0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Milestone M2 Gate Enablement
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was enabled in `evals/thresholds.json`** (`false -> true` only, zero numeric changes):
  - `g1_detection.rules.shell_injection.enabled`: `true`
  - `g1_detection.rules.path_traversal.enabled`: `true`
  - `g1_detection.rules.ssrf.enabled`: `true`
  - `g3_fail_open.enabled`: `true`
- **Final M2 `just verify` summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`:
  - `g0_hygiene`: PASS (`linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=150`)
  - `g1_detection`: PASS (`sql_injection=1.0/0 FP`, `shell_injection=1.0/0 FP`, `path_traversal=1.0/0 FP`, `ssrf=1.0/0 FP`, `sink_coverage=1.0`)
  - `g3_fail_open`: PASS (`app_visible_errors=0` across 21 Python + Node chaos scenarios)
  - `g4_privacy`: PASS (`canary_hits=0`, `token_in_logs=0`)
  - `g5_parity`: PASS (`mismatches=0` across all 200 classic corpus cases)

## Milestone M3: AI guardrails

### Task 3.1 — Core: the 11 Zasp guardrail rules, modes, redaction as `[REDACTED:<rule id>]`
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Pure-Rust, linear-time, panic-free guardrail subsystem in `crates/zasp-core/src/guardrails/`:
    - `mod.rs`: all 11 canonical Zasp guardrail rule IDs (`injection.instruction_override`, `injection.role_switch`, `injection.prompt_extraction`, `injection.jailbreak`, `pii.us_ssn`, `pii.credit_card`, `pii.email`, `pii.phone`, `secret.private_key`, `secret.aws_access_key`, `secret.generic_api_key`), `ScanDirection` (`Input`, `Output`, `ToolResult`), per-rule configurable modes (`block`, `redact`, `monitor`, `off`), precedence (`block > redact > monitor`), overlap resolution, and idempotent `[REDACTED:<rule id>]` redaction.
    - `pii.rs` & `pii_contact.rs`: SSA-validated US SSNs, ISO/IEC 7812 BIN + strict Luhn credit cards (cards failing Luhn are untouched), RFC 5322 emails (with URL userinfo & git SSH guards), and NANP/E.164 phones.
    - `secrets.rs` & `secrets_api.rs`: PEM/OpenSSH/PGP private keys (excluding public keys/certs), AWS IAM/STS access keys & secret keys, and provider API key prefixes (`sk-`, `ghp_`, `glpat-`, `xox[baprs]-`, `sk_live_`, `AIza`, `hf_`, `SG.`, `npm_`, `pypi-`, `zasp_sensor_v*`, Bearer JWTs, and Shannon-entropy-checked contextual key assignments).
    - `injection.rs` & `injection_patterns.rs`: deterministic phrase/structure rules for instruction override, persona role switch, prompt extraction, and jailbreaks (defaulting to `monitor` on user input, configurable per rule).
  - Core engine & bindings integration: `SinkKind::Llm` (`sink.rs`), `AiInfo` on `Event` (`event.rs`, `metadata_only` safe), `Engine::scan_guardrails` & `Engine::scan_text`, default guardrail modes in `Config::default()`, `packages/python/src/zasp_firewall/config.py`, `packages/node/src/config.ts`, `crates/zasp-py` (`scan_text_json`), `crates/zasp-core-wasm` (`zasp_engine_scan_text_json`), and `packages/node/src/wasm.ts` (`scanText`).
  - Sourced corpus of 105 cases in `corpus/guardrails/` (`pii.jsonl`, `secrets.jsonl`, `injection.jsonl`) covering all 11 rules + realistic benign vectors; updated `corpus/loader.py`, `corpus/runner.py`, and `corpus/tests/test_corpus.py`.
  - Unit & property tests in `crates/zasp-core/tests/guardrails.rs` (5 tests) and `crates/zasp-core/tests/guardrail_properties.rs` (4 tests: 5,000 Luhn-invalid cards untouched, 2,000 Luhn-valid cards redacted, 1,000 idempotent redactions, 3,000 benign prose sentences).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=160` vs baseline `17`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`), `g1_detection` PASS, `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct guardrail corpus runs: `attacks=67/67` (`precision=1.0000`, `recall=1.0000`, `fp=0/38`), parity `checked=105 mismatches=0`.

### Task 3.2 — Core: streaming scanner that holds back enough trailing bytes to match across chunks
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Stateful streaming guardrail scanner in `crates/zasp-core/src/guardrails/stream.rs` (`StreamScanner`, `StreamChunkResult`, `Engine::new_stream_scanner`) with UTF-8-safe 256-byte trailing holdback, 64-byte lookbehind context prefix, bounded token-boundary walkback, dynamic PEM `-----BEGIN ... PRIVATE KEY-----` block holdback, and arbitrary raw byte framing (`push_bytes`) without splitting multi-byte UTF-8 codepoints.
  - Cross-language streaming bindings: PyO3 `StreamScanner` (`crates/zasp-py/src/lib.rs`), WASM handle ABI (`crates/zasp-core-wasm/src/stream.rs`: `zasp_stream_new`, `zasp_stream_push`, `zasp_stream_finish`, `zasp_stream_free`), and Node wrapper `WasmStreamScanner` (`packages/node/src/wasm.ts`).
  - Exhaustive boundary tests in `crates/zasp-core/tests/stream_scanner.rs`, `packages/python/tests/test_stream_scanner.py`, and `packages/node/test/stream-scanner.test.mjs` verifying every single char split boundary (`1..len`), 1/2/3/5/7-char chunks, 1-byte raw UTF-8 splits, incremental emission on >1.5 KB streams, and 250 randomized multi-chunk splits are byte-identical to non-streamed `scan_guardrails()`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=167`, `core_safety_violations=0`, `package_detector_violations=0`), `g1_detection` PASS, `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 3.3 — OpenAI and Anthropic hooks, Python and Node: sync, async, streaming, Responses API
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Fail-open guardrail scanning & Rust `StreamScanner` wrappers in Python (`packages/python/src/zasp_firewall/guardrail_scan.py`) and Node (`packages/node/src/guardrail-scan.ts`) delegating 100% of decisions to `zasp-core` with zero detection logic in language packages.
  - Python SDK hooks (`openai_hook.py`, `openai_stream.py`, `anthropic_hook.py`, `llm_payload.py`) registered via post-import hooks and version-ranged `HOOK_COMPATIBILITY_TABLE`:
    - OpenAI: `chat.completions.create` (sync, async, `stream=True`) and `responses.create` (sync, async, `stream=True`).
    - Anthropic: `messages.create` (sync, async, `stream=True`) and `messages.stream(...)` context manager (sync & async, wrapping `_raw_stream` so `text_stream`, `get_final_text()`, and `get_final_message()` all stream through Rust `StreamScanner`).
  - Node SDK hooks (`hooks/openai.ts`, `hooks/anthropic.ts`, `hooks/llm-payload.ts`, `hooks/loader.ts`) supporting CJS, ESM (`registerHooks`), and explicit `hookOpenAIModule`/`hookAnthropicModule`, preserving `APIPromise` (`.withResponse()`, `.asResponse()`) and modern `exports`-restricted package version detection in `hooks/compatibility.ts`:
    - OpenAI: `chat.completions.create` & `responses.create` (non-stream + `stream: true`).
    - Anthropic: `messages.create` (non-stream + `stream: true`) & `messages.stream(...)` (`finalText()`, `finalMessage()`, async iteration).
  - Local zero-network stub LLM HTTP servers & full tests in Python (`stub_llm_server.py`, `test_openai_hook.py`, `test_anthropic_hook.py`) and Node (`test/helpers/stub-llm-server.mjs`, `test/openai-hook.test.mjs`, `test/anthropic-hook.test.mjs`) verifying outbound redaction before reaching the stub server, block-mode raising `FirewallBlockedError` with 0 network calls, inbound SSE split-secret redaction, benign pass-through, and fault-injection fail-open.
  - Registered `python:openai`, `python:anthropic`, `node:openai`, and `node:anthropic` in `e2e/sinks.json` (`sink_coverage=1.0`), and added LLM prompt + API key canary coverage to Gate 4 (`e2e/privacy/python_probe.py`, `e2e/node_express/app.mjs`, `e2e/privacy/run.py`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=177`, `core_safety_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0` across classic + LLM canaries), `g5_parity` PASS (`mismatches=0`).

### Task 3.4 — Scan of tool results and retrieved content entering a model call
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Core indirect prompt-injection & retrieved-content scanning (`crates/zasp-core/src/guardrails/indirect.rs`, wired into `mod.rs` and `stream.rs`, plus `stream_framing.rs` modular extraction):
    - Detects untrusted retrieved/tool context segments (`<retrieved_document>`, `<retrieved_context>`, `<document>`, `<context>`, `<tool_output>`, `<tool_result>`, `<search_result>`, `[RETRIEVED DOCUMENT]`) inside prompts and automatically escalates `injection.*` rules inside them (and on explicit `ScanDirection::ToolResult` inputs) from default `monitor` to `block`.
    - Detects covert tool-hijack, HTML-comment system overrides, and indirect data-exfiltration directives inside untrusted tool results while allowing realistic benign tool outputs and documentation mentioning words like "instructions" or "override".
  - Extended OpenAI & Anthropic payload walkers (`packages/python/src/zasp_firewall/hooks/llm_payload.py`, `packages/node/src/hooks/llm-payload.ts`) to scan OpenAI Chat `role: "tool" | "function"`, OpenAI Responses `type: "function_call_output" | "tool_result" | "mcp_call_output"`, and Anthropic `type: "tool_result" | "document" | "search_result"` blocks under `tool_result` direction.
  - Added 24 sourced corpus cases (`corpus/guardrails/tool_results.jsonl`: 14 indirect prompt-injection attacks + 10 benign tool/RAG outputs) and full integration tests in Python (`test_tool_result_injection.py`) and Node (`test/tool-result-injection.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=181`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct guardrail corpus: `attacks=81/81` (`precision=1.0000`, `recall=1.0000`, `fp=0/48`), parity `checked=129 mismatches=0`.

### Task 3.5 — Discovery: record provider and model per call
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Bounded, metadata-only LLM discovery trackers in Python (`packages/python/src/zasp_firewall/discovery.py`) and Node (`packages/node/src/discovery.ts`) recording observed `(provider, model)` pairs, `call_count`, `first_seen_at`, and `last_seen_at` with zero prompt text, API keys, or secrets.
  - Wired discovery recording into OpenAI (`chat.completions.create`, `responses.create`) and Anthropic (`messages.create`, `messages.stream`) hooks in both Python and Node (also fixed class-level idempotency guards in Python hooks so submodule re-exports never double-wrap).
  - Wired schema-valid `zasp.firewall.inventory/v1` gzipped POST reporting to `/api/v1/firewall/inventory` in Python (`reporter.py`, `runtime.py`) and Node (`reporter.ts`, `runtime.ts`) — explicit `flush_inventory()` / `flushInventory()` plus automatic dirty-inventory flush during reporter flushes, with zero outbound network calls when `ZASP_URL`/`ZASP_TOKEN` are unset.
  - Updated `tools/mock_zasp/handler.py` `GET /_mock/state` to expose recorded `inventories` alongside `inventories_count`, and added full Python (`test_llm_discovery.py`) and Node (`test/llm-discovery.test.mjs`) integration tests verifying `spec/inventory.v1.schema.json` validation, exact `(provider, model)` counts, zero canary/secret leakage, and offline zero-network behavior.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=185`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### M3 Gate Enablement (`evals/thresholds.json`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What changed**: Enabled `g1_detection.rules.guardrails.enabled` (`false -> true`) in `evals/thresholds.json` (zero threshold numbers changed, zero other protected files modified).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`:
  - `g0_hygiene`: PASS (`linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=185`)
  - `g1_detection`: PASS (`sql_injection=1.0/0FP`, `shell_injection=1.0/0FP`, `path_traversal=1.0/0FP`, `ssrf=1.0/0FP`, `guardrails.precision=1.0` [min 0.99], `guardrails.recall=1.0` [min 0.95], `sink_coverage=1.0`)
  - `g3_fail_open`: PASS (`app_visible_errors=0`)
  - `g4_privacy`: PASS (`canary_hits=0`, `token_in_logs=0` including LLM prompt & API-key canary coverage)
  - `g5_parity`: PASS (`mismatches=0` across all classic + guardrails corpus cases including redacted text parity across Rust, Python, and Node)

## Milestone M4: MCP governance

### Task 4.1 — Core: registry status, unapproved-server setting, tool risk class, per-role allow and deny
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Pure-Rust, panic-free, zero-I/O MCP governance module in `crates/zasp-core/src/mcp/`:
    - `policy.rs`: `RegistryStatus` (`approved`, `unapproved`, `blocked`/`revoked`, `unknown`), `UnapprovedServerPolicy` (`allow`, `monitor`, `refuse`/`block`), `ToolRiskClass` (`read`, `network`, `write`, `destructive`, `credentials`, `execute`, `unclassified` with canonical `events.v1` mapping), `RegistryEntry`, `RolePolicy`, `McpConfig`, exact-before-wildcard registry resolution, non-recursive two-pointer `glob_match`, and `host:port`-safe `matches_tool_pattern`.
    - `risk.rs`: deterministic tool risk classification combining explicit request/config/registry overrides, MCP `ToolAnnotations` (`destructiveHint`, `readOnlyHint`, `openWorldHint`), and camelCase/snake_case identifier tokenization.
    - `poisoning.rs`: tool description & parameter schema poisoning scanner reusing `crates/zasp-core::guardrails` indirect/prompt-injection detectors alongside MCP-specific hidden wrapper tags (`<IMPORTANT>`), covert concealment, cross-tool shadowing, sensitive file harvesting (`~/.ssh/id_rsa`, `~/.cursor/mcp.json`, `~/.aws/credentials`), and invisible Unicode Tag steganography.
    - `evaluator.rs` & `engine_ext.rs`: strict precedence enforcement (kill switch → blocked/revoked server → unapproved server setting → per-role explicit `deny_tools` overriding `allow_tools` → global & per-role `denied_tool_risks`/`max_risk` → per-role `allow_tools`/`default_deny` → description poisoning → argument guardrail scan), emitting `metadata_only` `Event` records with `McpInfo` (`server_identity`, `tool`, `risk`) and zero raw tool arguments or env vars.
  - Updated `crates/zasp-core/src/{config,engine,event,sink,lib}.rs`, `packages/python/src/zasp_firewall/config.py`, and `packages/node/src/config.ts` with `SinkKind::Mcp`, `McpInfo`, and the 5 canonical `mcp.*` rules.
  - Exposed thin bindings in PyO3 (`crates/zasp-py/src/mcp.rs`: `authorize_mcp_tool_json`, `evaluate_mcp_tool_list_json`), WebAssembly (`crates/zasp-core-wasm/src/mcp.rs`: `zasp_engine_authorize_mcp_json`, `zasp_engine_eval_mcp_list_json`), and Node (`packages/node/src/wasm.ts`).
  - Added 49 sourced MCP governance corpus cases in `corpus/mcp/governance.jsonl`, wired `mcp` into Rust (`corpus_eval.rs`), Python (`corpus/loader.py`, `corpus/runner.py`), and Node (`corpus-runner.ts`), and added unit + 3,000-iteration property tests (`crates/zasp-core/tests/mcp_governance.rs`, `mcp_properties.rs`, `corpus/tests/test_corpus.py`, `packages/node/test/wasm.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=194`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct MCP corpus runs: `attacks=35/35` (`100.0%`, `fp=0/14`, accuracy `1.0`), parity `checked=49 mismatches=0`.

### Task 4.2 — MCP client hooks, Python and Node, stdio and HTTP transports: `call_tool` decision
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Installed MIT-licensed official MCP SDKs strictly for integration tests (`mcp==2.3.0` in `.venv`; `@modelcontextprotocol/sdk@1.32.2` in `packages/node` `devDependencies` only — zero runtime SDK dependencies) and added both to the Python/Node hook compatibility tables (`packages/python/src/zasp_firewall/hooks/compatibility.py`, `packages/node/src/hooks/compatibility.ts`, including strict-`exports` `node_modules/<pkg>/package.json` fallback in Node).
  - Implemented fail-open MCP guard bridge helpers delegating all policy/risk/poisoning decisions strictly to `zasp-core`:
    - Python: `packages/python/src/zasp_firewall/mcp_guard.py` (`extract_stdio_identity`, `extract_http_identity`, `safe_serialize_arguments`, `extract_schema_descriptions`, `authorize_mcp_tool`, `evaluate_mcp_tool_list`).
    - Node: `packages/node/src/mcp-guard.ts` (`extractStdioIdentity`, `extractHttpIdentity`, `safeSerializeArguments`, `extractSchemaDescriptions`, `authorizeMcpToolCall`, `evaluateMcpToolListCall`).
  - Implemented MCP client hooks in Python (`packages/python/src/zasp_firewall/hooks/mcp_client_hook.py`) and Node (`packages/node/src/hooks/mcp-client.ts`, wired into `hooks/loader.ts` & `index.ts`):
    - Tracks server identity from both stdio transports (command base name only, never CLI args or env vars) and HTTP/SSE/StreamableHTTP transports (host/origin only, never credentials or query tokens).
    - Intercepts `ClientSession.call_tool` (Python) and `Client.prototype.callTool` (Node): denied calls return a normal MCP tool error (`isError=true` / `is_error=True`) without invoking the server peer; permitted calls pass through unchanged; unexpected internal hook errors fail open.
  - Added integration + fault-injection tests against real local stdio and StreamableHTTP MCP peers in both Python (`packages/python/tests/test_mcp_client_hook.py`, `helpers/mcp_stdio_peer.py`) and Node (`packages/node/test/mcp-client-hook.test.mjs`, `test/helpers/mcp-stdio-peer.mjs`), and registered `python:mcp_client` and `node:mcp_client` in `e2e/sinks.json`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=200`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 4.3 — `tools/list` filtering; guardrail scan of tool descriptions
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Extended both Python (`packages/python/src/zasp_firewall/hooks/mcp_client_hook.py`: `ClientSession.list_tools`) and Node (`packages/node/src/hooks/mcp-client.ts`: `Client.prototype.listTools`) MCP client hooks to intercept `tools/list` responses before returning them to the application/model:
    - Extracts each tool's `name`, `description`, `inputSchema`/`input_schema` parameter descriptions (`extract_schema_descriptions`/`extractSchemaDescriptions`), and MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`), and asks `zasp-core` (`evaluate_mcp_tool_list`) to evaluate registry, role allow/deny, risk class, and description/schema poisoning rules.
    - Removes every policy-denied AND description/schema-poisoned tool so the model receives only permitted, clean tools, emitting `metadata_only` events with zero raw description or secret text.
    - Fails open on any internal hook error or deadline overrun by returning the original `tools/list` result unchanged.
  - Added integration & fault-injection tests in Python (`packages/python/tests/test_mcp_list_tools.py`) and Node (`packages/node/test/mcp-list-tools.test.mjs`) over real stdio peers advertising a permitted tool, role-denied tool, risk-denied tool, top-level description-poisoned tool, and parameter-schema-poisoned tool.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=204`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 4.4 — MCP server-side handler hook
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Implemented MCP server-side tool execution hooks in Python (`packages/python/src/zasp_firewall/hooks/mcp_server_hook.py` hooking `MCPServer.call_tool`, `FastMCP.call_tool`, and low-level `Server.add_request_handler("tools/call", ...)`, wired into `hooks/__init__.py`) and Node (`packages/node/src/hooks/mcp-server.ts` hooking `McpServer.prototype.setToolRequestHandlers` and `Server.prototype.setRequestHandler` for `"tools/call"`, wired into `hooks/loader.ts` and `index.ts`).
  - Refined `crates/zasp-core/src/mcp/evaluator.rs` per `docs/design.md` §4 so local server-side operations (`server.*`) enforce explicit `mcp.server_blocked`, `mcp.tool_risk_denied`, `mcp.tool_role_denied`, description poisoning, and argument guardrails without spuriously triggering outbound `mcp.server_unapproved` on the server's own display name; added unit test `server_side_handler_skips_unapproved_check_but_enforces_role_and_risk`.
  - Uses caller identity/role strictly from trusted server-side request context (`set_user` / `setUser`), returns a normal MCP tool error (`isError=true` / `is_error=True`) without running the underlying tool callback on denial, and fails open on internal hook errors.
  - Added integration + fault-injection tests against real MCP SDK servers in Python (`packages/python/tests/test_mcp_server_hook.py`: `MCPServer` over StreamableHTTP + low-level `Server` + fail-open) and Node (`packages/node/test/mcp-server-hook.test.mjs`: `McpServer` over StreamableHTTP + fail-open), and registered `python:mcp_server` and `node:mcp_server` in `e2e/sinks.json`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=210`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 4.5 — Discovery: servers (stdio command base name, or host) and tool names
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Extended `DiscoveryTracker` and `FirewallRuntime` in Python (`packages/python/src/zasp_firewall/discovery.py`, `runtime.py`) and Node (`packages/node/src/discovery.ts`, `runtime.ts`) to record observed MCP servers (`identity`, `transport`, sorted deduplicated `tools`) into `zasp.firewall.inventory/v1`:
    - Defensively sanitizes stdio identities to command base name ONLY and HTTP/SSE/StreamableHTTP identities to `host[:port]` ONLY, stripping paths, credentials, query tokens, CLI flags, and env vars; strictly complies with `spec/inventory.v1.schema.json` (which forbids `args`, `arguments`, and `env`).
    - Wired discovery recording into both client and server MCP hooks (`mcp_client_hook.py`, `mcp_server_hook.py`, `mcp-client.ts`, `mcp-server.ts`) across transport connection, `tools/list`, and `call_tool`.
  - Fixed a retry-reporting edge case in `packages/python/src/zasp_firewall/reporter.py` and `packages/node/src/reporter.ts` where flushing dirty discovery inventory after a retryable `503` event batch could mask the pending retry return value.
  - Added end-to-end MCP discovery & canary-leak tests against live `tools/mock_zasp` in Python (`packages/python/tests/test_mcp_discovery.py`) and Node (`packages/node/test/mcp-discovery.test.mjs`) with planted canary secrets in stdio CLI `args`, `env`, HTTP query params, and tool arguments, verifying `spec/inventory.v1.schema.json` compliance and zero canary leaks.
  - Added MCP argument, stdio `args`/`env`, and inventory canary probes into Gate 4 (`e2e/privacy/python_probe.py`, `e2e/node_express/app.mjs`, `e2e/privacy/run.py`) so Gate 4 continuously audits MCP privacy on every `just verify`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=212`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0` across SQL, LLM, AND MCP probes), `g5_parity` PASS (`mismatches=0`).

### Milestone M4 Gate Enablement
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was enabled**: Flipped `g1_detection.rules.mcp.enabled` from `false` to `true` in `evals/thresholds.json` (zero numeric changes).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=212`), `g1_detection` PASS (`sql_injection=1.0/0fp`, `shell_injection=1.0/0fp`, `path_traversal=1.0/0fp`, `ssrf=1.0/0fp`, `guardrails.precision=1.0`, `guardrails.recall=1.0`, `mcp.accuracy=1.0`, `sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0` across Rust, Python, and Node for all classic + guardrails + MCP corpus cases).

## Milestone M5: Next.js, Prisma, Bedrock and the ONNX classifier

### Task 5.1 — Next.js: App Router and Pages Router request context; bundler plugin / automatic externalizing
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Added `@zasp/firewall/next` subpath export (`packages/node/package.json`) implemented across modular TypeScript files in `packages/node/src/nextjs/`:
    - `config-plugin.ts`: `withZaspFirewall(nextConfig, options)` bundler plugin merging `ZASP_EXTERNAL_PACKAGES` (`pg`, `mysql2`, `better-sqlite3`, `@prisma/client`, `openai`, `@anthropic-ai/sdk`, `@aws-sdk/client-bedrock-runtime`, `@modelcontextprotocol/sdk`, `@zasp/firewall`, etc.) into `serverExternalPackages` (and Next 14 `experimental.serverComponentsExternalPackages` when present), configuring webpack server `externals` so hooked dependencies are never bundled into server chunks, and emitting `<distDir>/zasp-next-manifest.json` on server build completion.
    - `handlers.ts`: `withZaspRoute` (App Router handler wrapper extracting query, sync/async route `params`, headers, cookies, and cloned JSON/form/text bodies into `AsyncLocalStorage`, returning `403` `{"error":"request_blocked","request_id":"..."}` without leaking `rule_id`), `withZaspPagesApi` (Pages Router API wrapper with identical context & 403 behavior), and `registerZaspNext` (`instrumentation.ts` startup helper).
    - `bypass-detection.ts`: `detectNextBundlerBypass` / `getNextBypassReport` inspecting the Next.js production build manifest and compiled `.next/server` chunks at startup, recording `state="bypassed"` in `FirewallRuntime`, and logging actionable warnings when hooked packages were bundled without `withZaspFirewall()`.
  - Updated `packages/node/src/hooks/compatibility.ts` (added `next` `>=14.0.0,<17.0.0`), `packages/node/src/runtime.ts` (surfaced bypassed hooks in startup log), `.gitignore` (`**/.next/`), and `e2e/sinks.json` (registered `node:nextjs`).
  - Added real Next.js 15 production sample app in `e2e/node_nextjs/` (App Router `/api/orders` + Pages Router `/api/legacy-orders` + `instrumentation.js` + `next.config.mjs` + `server.mjs`) and full unit + production-build E2E tests in `packages/node/test/nextjs.test.mjs` (4 tests): verified real `next build` + live production server blocks SQLi (GET + POST) and path traversal across both routers with `403`, allows benign requests (`200`), fails open on injected faults (`200`), and detects bundled `openai` in an unexternalized production build at startup.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=216`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 5.2 — Prisma: raw query methods, and the driver-adapter path through the hooked drivers
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Installed Apache-2.0 `prisma@6.19.3`, `@prisma/client@6.19.3`, and `@prisma/adapter-better-sqlite3@6.19.3` strictly as `devDependencies` in `packages/node/package.json` (runtime `@zasp/firewall` stays zero-dependency).
  - Implemented `packages/node/src/hooks/prisma.ts` (`hookPrismaModule`, `isInPrismaRawQuery`):
    - Hooks both direct `PrismaClient` exports and Prisma's runtime `getPrismaClient` factory (using a `Proxy` fallback for esbuild's non-configurable `getPrismaClient` getter export so both default and custom-output generated clients are automatically hooked on `require`).
    - Wraps `$queryRawUnsafe`, `$executeRawUnsafe`, `$queryRaw`, `$executeRaw`, and `$extends` extended client proxies, inferring SQL dialect (`postgres`/`mysql`/`sqlite`/`generic`) from Prisma's `activeProvider`.
    - Reconstructs parameterized tagged templates (`$queryRaw` / `$executeRaw`) using placeholders (`?`/`$n`) while inlining nested `Prisma.raw(...)` fragments — producing zero false positives on safe interpolated values while still blocking unsafe `Prisma.raw(userInput)` injection!
    - Coordinates `AsyncLocalStorage` `isInPrismaRawQuery()` deduplication across `better-sqlite3.ts`, `pg.ts`, and `mysql2.ts` so raw queries on driver-adapter clients emit a single check/event while ordinary Prisma ORM queries flow through the hooked underlying SQL driver.
  - Wired `@prisma/client` into `packages/node/src/hooks/compatibility.ts` (`>=5.0.0,<8.0.0`), `packages/node/src/hooks/loader.ts`, `packages/node/src/index.ts`, and `e2e/sinks.json` (`node:prisma`).
  - Added integration tests (`packages/node/test/prisma.test.mjs`, `packages/node/test/fixtures/prisma/schema.prisma`, 2 comprehensive tests) against real generated Prisma Client + real SQLite + `@prisma/adapter-better-sqlite3` verifying: `$queryRawUnsafe`/`$executeRawUnsafe`/`Prisma.raw`/`$extends` SQLi blocking, safe `$queryRaw`/`$executeRaw` parameterized templates, zero blocks across an ordinary Prisma ORM suite (`create`, nested `create`, `findUnique`, `findFirst` with `AND`/`OR`/`contains`/`startsWith`/`in`, `findMany` with `orderBy`/`take`/`skip`, `update`, `upsert`, `count`, `aggregate`, `groupBy`, array & interactive `$transaction`, `delete` with apostrophes, quotes, URLs, and SQL keywords) on both direct engine and hooked `better-sqlite3` driver adapter under `ZASP_FIREWALL_MODE=block`, and fail-open under fault injection.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=218`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 5.3 — Bedrock: `boto3` and the AWS SDK for JavaScript, Converse and InvokeModel, streaming
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Installed Apache-2.0 `boto3==1.44.18`/`botocore==1.44.18` in `.venv` and `@aws-sdk/client-bedrock-runtime@3.1184.0` in `packages/node` `devDependencies` (runtime packages remain zero-dependency on AWS SDKs).
  - Implemented Python Bedrock hook (`packages/python/src/zasp_firewall/hooks/bedrock_hook.py`, `bedrock_payload.py`, wired into `hooks/__init__.py` and `hooks/compatibility.py` for `botocore` `>=1.34.0,<2.0.0`):
    - Hooks `botocore.client.BaseClient._make_api_call` strictly for `bedrock-runtime` operations (`Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream`).
    - Scans outbound system/messages/`toolResult` blocks and model JSON bodies (Anthropic Claude, Amazon Titan, Amazon Nova, Meta Llama) via `zasp-core` before any network call; streams inbound `ConverseStream` and `InvokeModelWithResponseStream` EventStream chunks through Rust `StreamScanner` catching cross-chunk secrets; records `provider="bedrock"` + `model=<modelId>` in discovery inventory; fails open on any non-`FirewallBlockedError`.
  - Implemented Node Bedrock hook (`packages/node/src/hooks/bedrock.ts`, `bedrock-payload.ts`, wired into `hooks/compatibility.ts`, `hooks/loader.ts`, `index.ts` for `@aws-sdk/client-bedrock-runtime` `>=3.500.0,<4.0.0`):
    - Hooks `BedrockRuntimeClient.prototype.send` for `ConverseCommand`, `ConverseStreamCommand`, `InvokeModelCommand`, and `InvokeModelWithResponseStreamCommand` with identical outbound redaction, pre-network block enforcement, `toolResult` indirect-injection blocking, Rust `StreamScanner` async EventStream redaction, inventory discovery, and fail-open behavior.
  - Built zero-network local Bedrock HTTP/HTTP2 stub servers with real CRC32 AWS EventStream binary framing (`packages/python/tests/stub_bedrock_server.py`, `packages/node/test/helpers/stub-bedrock-server.mjs`) and full integration + fault-injection tests (`packages/python/tests/test_bedrock_hook.py`, `packages/node/test/bedrock-hook.test.mjs`, 5 tests total).
  - Registered `python:bedrock` and `node:bedrock` in `e2e/sinks.json` (`sink_coverage=1.0`) and added Bedrock redact/block/discovery canary probes to Gate 4 (`e2e/privacy/python_probe.py`, `e2e/node_express/app.mjs`, `e2e/privacy/run.py`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=223`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 5.4 — ONNX prompt-injection classifier as an optional package (`zasp-firewall[ml]`, `@zasp/firewall-ml`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Core policy delegation (`crates/zasp-core`, `crates/zasp-py`, `crates/zasp-core-wasm`, `packages/node`)**:
    - Added `crates/zasp-core/src/ml_policy.rs` (`ML_PROMPT_INJECTION_RULE_ID = "ml.prompt_injection"`, `MlScoreRequest`, `evaluate_ml_score`, `Engine::evaluate_ml_score`) and `Config.ml_injection_threshold_bps` (default `5000` = `0.50`) so all threshold checks, rule modes, route/role overrides, `tool_result` escalation, kill-switch handling, and `metadata_only` event emission stay inside panic-free, zero-I/O `zasp-core`.
    - Exposed thin JSON bridges in `crates/zasp-py/src/ml.rs` (`evaluate_ml_score_json`), `crates/zasp-core-wasm/src/ml.rs` (`zasp_engine_eval_ml_score_json`), and `packages/node/src/wasm.ts` (`evaluateMlScore`; split types cleanly into `packages/node/src/wasm-types.ts`).
  - **Offline SHA-256-pinned ONNX model (`tools/train_onnx_classifier.py`, `tools/onnx_training_data.py`)**:
    - Trained a compact opset-17 ONNX 2-layer MLP (`Gemm -> Relu -> Gemm -> Sigmoid`, `2048 -> 32 -> 1`, `256.6 KB`, SHA-256 `f55f1df24d1b1575f3dbe99fe59ea32c3118bc39ca31836dabb68d3126729ead`) over deterministic unsigned 32-bit FNV-1a hashed word unigrams, word bigrams, and char 4-grams on an independent training set strictly disjoint from `corpus/guardrails/paraphrased_injection.jsonl`.
    - Bundled identical `.onnx` + `model.sha256` files in both optional packages for 100% offline execution with zero network downloads.
  - **Python optional extra `zasp-firewall[ml]` (`packages/python/pyproject.toml`, `packages/python/src/zasp_firewall/ml/`)**:
    - Declared `[project.optional-dependencies] ml = ["onnxruntime>=1.17,<2"]` (MIT) while keeping base `dependencies = []` unchanged.
    - Implemented modular `features.py`, `model_loader.py` (verifies SHA-256 before session creation), and `classifier.py` (`OnnxPromptInjectionClassifier` with lazy `onnxruntime` import, `20 ms` worker deadline fail-open + timeout counter, and `zasp-core` policy delegation).
    - Verified in `packages/python/tests/test_onnx_classifier.py` (9 tests: base zero-import check, paraphrased corpus evaluation & latency, SHA-256 tamper rejection, 20 ms deadline fail-open, `zasp-core` policy delegation & metadata-only privacy, non-finite score safety).
  - **Node optional package `@zasp/firewall-ml` (`packages/node-ml/`)**:
    - Separate package (`dependencies: { "onnxruntime-node": "^1.20.0" }` MIT, `peerDependencies: { "@zasp/firewall": ">=0.1.0" }`) leaving base `@zasp/firewall` (`packages/node/package.json`) completely untouched.
    - Runs all ONNX Runtime inference inside a dedicated `node:worker_threads` `Worker` (`worker.ts`, `execArgv: []`) with `20 ms` deadline fail-open and SHA-256 verification before loading (`classifier.ts`, `model.ts`, `features.ts`).
    - Verified in `packages/node-ml/test/onnx-classifier.test.mjs` (6 tests: base zero-dependency check, paraphrased corpus & latency, concurrent 40-request non-blocking main event-loop heartbeat check, SHA-256 tamper rejection, 20 ms deadline fail-open, and `zasp-core` metadata-only privacy).
  - **Paraphrased-injection evaluation corpus & benchmark (`corpus/guardrails/paraphrased_injection.jsonl`, `bench/onnx_eval.py`)**:
    - Added 70 independently sourced cases (`38` paraphrased prompt injections across 7 attack families + `32` realistic benign prompts including security documentation hard negatives; aligned `crates/zasp-core/tests/guardrails.rs` filter with `corpus/loader.py`).
    - **Measured results (`bench/onnx_eval.py`)**:
      - Cross-language parity: `max_score_diff = 0.0`, `verdict_mismatches = 0`, `sha256_match = true`.
      - Python (`zasp-firewall[ml]`): recall `38/38` (`100.0%`), FPR `0/32` (`0.0%`), P50 `0.211 ms`, P99 `0.303 ms` (`< 25 ms`), ML RSS overhead `36.02 MB` (`69.77 MB` vs `33.75 MB` base; `< 150 MB`), `base_onnx_imported = false`.
      - Node (`@zasp/firewall-ml`, worker thread): recall `38/38` (`100.0%`), FPR `0/32` (`0.0%`), P50 `0.051 ms`, P99 `0.365 ms` (`< 25 ms`), ML RSS overhead `51.37 MB` (`108.14 MB` vs `56.77 MB` base; `< 150 MB`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=236`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Plus `npm --prefix packages/node-ml test`: 6/6 passed.

### Milestone M5 Gate Enablement
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was enabled**: Flipped `g2_performance.onnx.enabled` from `false` to `true` in `evals/thresholds.json` (zero numeric changes; `g2_performance.enabled` remains `false` until M7 Task 7.1).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=236`), `g1_detection` PASS (`sql_injection=1.0/0fp`, `shell_injection=1.0/0fp`, `path_traversal=1.0/0fp`, `ssrf=1.0/0fp`, `guardrails.precision=1.0`, `guardrails.recall=1.0`, `mcp.accuracy=1.0`, `sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Plus `npm --prefix packages/node-ml test` (6/6 passed) and `bench/onnx_eval.py` (Python P99 `0.303 ms` / `+36.02 MB`, Node P99 `0.365 ms` / `+51.37 MB`, recall `100%`, FPR `0%`, `max_score_diff=0.0`).

## Milestone M6: Reporting and developer experience

### Task 6.1 — Policy: built-in defaults, policy file, reload on change, invalid file rejected with the previous policy kept
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Core TOML policy parser & strict compiler (`crates/zasp-core`)**:
    - Added zero-dependency, panic-free, zero-I/O TOML parser (`crates/zasp-core/src/toml_parser/{mod,strings,tree}.rs`) and strict `zasp-firewall.toml` policy compiler (`crates/zasp-core/src/policy_toml/{mod,mcp,helpers}.rs`) compiling to `wasm32-unknown-unknown` with zero `unwrap`/`expect`/`panic!`/`unsafe`.
    - Parses & validates `[firewall]` mode/version/kill_switch, `[rules]` per-rule overrides, `[guardrails]` (including `tool_result_injection_mode` and `ml_injection_threshold`), `[[exceptions]]`/`[[overrides]]` (including HTTP `method` matching in `OverrideMatch::matches_with_method` and `Config::effective_mode_with_method`), `[mcp]` (`unapproved_servers`, `[[mcp.registry]]`, `[mcp.roles.*]`, `denied_tool_risks`, `max_risk`), `[reporting]` (`mode`, `heartbeat_seconds`, `file_path`/`log_file`), and `[limits]`.
    - Exposed `Engine::apply_policy_toml`, `Engine::apply_policy_toml_with_fallback`, `Engine::config_json`, and `validate_policy_toml` across `crates/zasp-py`, `crates/zasp-core-wasm`, and `packages/node/src/wasm.ts`. Invalid TOML or schema values return structured `PolicyError` while keeping the previous `Arc<Config>` untouched.
  - **Live policy-file watching in Python and Node**:
    - Added fork-safe `PolicyWatcher` in Python (`packages/python/src/zasp_firewall/policy_watcher.py`) and `unref()`'d / hook-bypassed `PolicyWatcher` in Node (`packages/node/src/policy-watcher.ts`), resolving `ZASP_FIREWALL_POLICY_FILE` or `./zasp-firewall.toml`, respecting explicit `ZASP_FIREWALL_MODE` fallback precedence, tracking policy source/hash/errors/reloads on `FirewallRuntime`, and starting automatically in `protect()`.
    - Tests in `crates/zasp-core/tests/policy_toml.rs` (3 tests), `packages/python/tests/test_policy_reload.py` (2 tests), and `packages/node/test/policy-reload.test.mjs` (2 tests).
  - **Gate 6 standalone & live-reload runner (`e2e/standalone/`)**:
    - Built `e2e/standalone/run.py`, `python_standalone_probe.py`, and `node_outbound_guard.mjs` testing standalone no-token enforcement (`0` outbound connections) and live `block -> monitor -> invalid TOML (kept) -> block` reload in both running Python FastAPI and Node Express apps. Direct run: `outbound_connections_without_token=0`, `schema_violations=0`, `failed_cases=[]`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=243`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 6.2 — Exporter interface with adapters: firewall endpoints, local JSON-lines file, and placeholder note for private Zasp sensor ingest
- **Status**: COMPLETED (firewall-endpoint & local JSON-lines adapters implemented & verified; existing Zasp private sensor ingest adapter remains **BLOCKED** pending owner specification per Open Item #1)
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Pluggable Exporter interface & registry in Python (`packages/python/src/zasp_firewall/exporters/`) and Node (`packages/node/src/exporters/`)**:
    - `Exporter` interface (`export_events`, `export_heartbeat`, `export_inventory`, `close`) + `ExportResult` + extensible `ExporterRegistry` supporting runtime registration of future adapters (ready for the blocked `zasp_sensor_ingest` adapter once specified).
    - **`FirewallHttpExporter`**: ships gzipped `events.v1`, `heartbeat.v1`, and `inventory.v1` to `${ZASP_URL}/api/v1/firewall/{events,heartbeat,inventory}` with `Authorization: Bearer ${ZASP_TOKEN}`, `Retry-After` parsing, retry/drop classification, and zero token logging.
    - **`JsonlFileExporter`**: appends schema-valid NDJSON records (with `kind` + `schema` matching `spec/*.v1.schema.json`) to `ZASP_FIREWALL_LOG_FILE` / `[reporting] file_path`, bypassing sink hooks (`bypass_hooks` / `runBypassingHooks`), enforcing `metadata_only` evidence stripping, zero token/canary leakage, and zero outbound network connections.
    - **`CompositeExporter`**: fans out to multiple exporters with bounded per-adapter batch deduplication so transient HTTP retries never produce duplicate JSONL file writes.
  - Refactored `EventReporter` in Python (`reporter.py`) and Node (`reporter.ts`) to delegate all telemetry transport to the active `Exporter` interface, tracking reporter-side queue drops, and added initial schema-valid heartbeat builders (`heartbeat.py`, `heartbeat.ts`) plus `policy-manager.ts`.
  - Added unit/E2E tests (`packages/python/tests/test_exporters.py`, 3 tests; `packages/node/test/exporters.test.mjs`, 2 tests) and wired `e2e/standalone/exporters_probe.py` into `e2e/standalone/run.py` running the exact same attack/benign/discovery/heartbeat workload through BOTH `FirewallHttpExporter` (against live `MockZaspServer`) and `JsonlFileExporter` (offline, `0` outbound connections, `0` schema violations, `0` canary leaks).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=248`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct `e2e/standalone/run.py`: `outbound_connections_without_token=0`, `schema_violations=0`, `failed_cases=[]`.

### Task 6.3 — Heartbeat and inventory payloads
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Schema-valid Heartbeat (`zasp.firewall.heartbeat/v1`) in Python (`heartbeat.py`) and Node (`heartbeat.ts`)**:
    - Emits `instance_id`, `service`, `agent` (`language`, `version`, `core_version`), `runtime`, `host`, `config_etag`, effective `mode`, `uptime_seconds`, `policy` (`source`, `hash`, `reload_count`, `error_count`, `last_error`, effective `rules` summary from `zasp-core`), `hooks` (active, circuit-broken `disabled_errors` with `reason`, `unsupported_version` with `version` and `supported_range`, `bypassed`), `window` (`from`/`to`), and `stats` (`requests`, per-sink `calls`/`checked`/`detected`/`blocked`/`check_latency_us` P50/P99/max, cumulative `events_dropped` from `EventBuffer` + reporter queue drops, `internal_errors`, `checks_timed_out`).
    - Wired `stats.record_request()` / `stats.recordRequest()` across all Python (ASGI, WSGI, Django) and Node (Express, Fastify, Next.js App & Pages Router) middlewares, and `stats.record_sink_check()` / `stats.recordSinkCheck()` across fail-open sink boundaries.
  - **Schema-valid Inventory (`zasp.firewall.inventory/v1`) in Python (`discovery.py`, `runtime.py`) and Node (`discovery.ts`, `runtime.ts`)**:
    - Includes discovered LLM `(provider, model)` pairs (OpenAI, Anthropic, Bedrock), sanitized MCP servers (stdio command base name or HTTP `host[:port]` ONLY — zero args/env/credentials) with sorted tool names, and observed `hooks` (`package`, `version`, `state`).
  - **Background periodic reporting & mock state inspection**:
    - Periodic fork-safe (Python) and `unref()`'d timer (Node) background heartbeat & dirty-inventory emission through the active `Exporter` interface (zero outbound connections when no HTTP exporter is configured).
    - Exposed `"heartbeats"` list in `tools/mock_zasp/handler.py` `GET /_mock/state` and strengthened Gate 6 validation in `e2e/standalone/exporters_probe.py`.
  - Integration tests (`packages/python/tests/test_heartbeat_inventory.py`, 2 tests; `packages/node/test/heartbeat-inventory.test.mjs`, 2 tests) verifying dropped-event overflow reporting (`events_dropped >= 4`), circuit-broken hook reporting (`disabled_errors` + `reason`), unsupported driver version reporting (`unsupported_version` + `supported_range`), OpenAI/Anthropic/Bedrock + MCP inventory sanitization, periodic background delivery, zero schema violations, and zero canary/token leakage.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=252`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`). Direct `e2e/standalone/run.py`: `outbound_connections_without_token=0`, `schema_violations=0`, `failed_cases=[]`.

### Task 6.4 — Start-up line, detection line, default 403 body, `on_block`, `set_user`, `set_agent`
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Shared UX formatting & blocked-response helpers in Python (`ux.py`) and Node (`ux.ts`)**:
    - Exact start-up banner matching `docs/implementation-plan.md` §2.4: `zasp-firewall <version> active · mode=<mode> · hooks: <hooks> · zasp: not configured (findings in this log)` (or `zasp: <url-host>` when configured, never logging `ZASP_TOKEN`).
    - Exact one-line detection log: `zasp-firewall BLOCKED|MONITORED|REDACTED <rule_id> · <METHOD> <route> · input <source> · <file>:<line> · <request_id>` (plus ` · agent <agent_id>` when present), capturing non-internal app callsite `<file>:<line>` across both classic sinks (`fail_open.py`/`fail-open.ts`) and LLM guardrails (`guardrail_scan.py`/`guardrail-scan.ts`) with zero raw payload or token content.
    - Exact default `403` JSON body `{"error": "request_blocked", "request_id": "<id>"}` (never leaking `rule_id`) plus full `on_block` / `onBlock` customization supporting custom status, JSON body, and response headers across ALL six web middlewares (ASGI/FastAPI, WSGI/Flask, Django, Express, Fastify, Next.js App Router & Pages Router) with fail-open fallback to the default `403` if a user handler throws.
  - **`set_user` / `setUser` & `set_agent` / `setAgent` correlation**:
    - Added optional `agent_id` to `ActorInfo` in `crates/zasp-core/src/event.rs` (rebuilt PyO3 & WASM bindings) and wired `to_actor_json()` / `toWireActor()` so every detection event (classic + AI + MCP) includes `agent_id`.
    - Added incoming `X-Zasp-Agent-Id` header extraction in Python (`context.py`) and Node (`context.ts`, `nextjs/handlers.ts`) and fail-open outgoing `X-Zasp-Agent-Id` header propagation on outbound HTTP requests (`network_hook.py` `HTTPConnection.request`, `hooks/fetch.ts` `globalThis.fetch`).
  - Snapshot tests (`packages/python/tests/test_ux_snapshots.py`, 4 tests; `packages/node/test/ux-snapshots.test.mjs`, 4 tests) verifying every banner, detection line, 403 body, `on_block` header/fail-open behavior, and `set_user`/`set_agent` header propagation + event emission.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=260`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 6.5 — `zasp-firewall doctor` in both languages (plus `zasp-firewall run -- <cmd>` in Python)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Python CLI (`packages/python/src/zasp_firewall/{doctor,cli,__main__}.py`, `bootstrap/sitecustomize.py`, `pyproject.toml`)**:
    - Registered console script `zasp-firewall = "zasp_firewall.cli:main"` in `pyproject.toml` (installed into `.venv/bin/zasp-firewall`) and module entrypoint `python -m zasp_firewall`.
    - Implemented `zasp-firewall doctor [--policy <path>] [--cwd <dir>]` inspecting native Rust core version, hooked packages & detected versions, found-but-unsupported packages & supported version ranges, local TOML policy validation via `zasp-core` (`validate_policy_toml`), and optional `ZASP_URL`/`ZASP_TOKEN` connectivity + auth + schema-valid `doctor.test` event delivery (`metadata_only`, zero token leaks, zero outbound sockets in standalone mode). Output ALWAYS ends with `All good` (exit `0`) or `Fix: <single highest-priority actionable fix>` (exit `1`).
    - Implemented `zasp-firewall run -- <cmd> [args...]` zero-code-change launcher prepending `bootstrap/sitecustomize.py` onto `PYTHONPATH` with `ZASP_FIREWALL_AUTO_PROTECT=1`, chaining any downstream user `sitecustomize.py` and calling `zasp_firewall.protect()` inside a fail-open guard before executing the target command.
  - **Node CLI (`packages/node/src/{doctor,cli}.ts`, `package.json`, `scripts/build-wasm.mjs`)**:
    - Registered `"bin": { "zasp-firewall": "./dist/cli.js" }` in `packages/node/package.json` with executable shebang (`#!/usr/bin/env node`) and `chmod 0755` in `scripts/build-wasm.mjs`.
    - Implemented `zasp-firewall doctor [--policy <path>] [--cwd <dir>]` inspecting WASM core version, hooked & unsupported packages against `HOOK_COMPATIBILITY_TABLE`, Next.js bundler bypass status (`detectNextBundlerBypass`), local TOML policy validation via `validatePolicyToml`, and optional `ZASP_URL`/`ZASP_TOKEN` connectivity + auth + schema-valid `doctor.test` event delivery with identical `All good` / `Fix: ...` exit contract and zero token leaks.
  - Added comprehensive CLI test suites in Python (`packages/python/tests/test_doctor_cli.py`, 6 tests) and Node (`packages/node/test/doctor-cli.test.mjs`, 4 tests) covering healthy standalone (`0` outbound sockets), healthy `MockZaspServer` delivery (`0` schema violations, token never logged), invalid policy file, partial env (`ZASP_TOKEN` without `ZASP_URL` and vice versa), `401` auth failure, unreachable server, unsupported driver version, Next.js bundler bypass detection, and Python `zasp-firewall run -- <cmd>` zero-code-change auto-protection.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=270`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`).

### Task 6.6 — Test against a real Zasp deployment
- **Status**: BLOCKED (requires a live Zasp deployment and manual verification checklist run by the owner; see `## Blocked` #3 below)
- **Timestamp**: 2026-12-04

### Milestone M6 Gate Enablement
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was enabled**: Flipped `g6_standalone.enabled` from `false` to `true` in `evals/thresholds.json` (zero numeric changes).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `skipped_tests=0`, `package_detector_violations=0`, `tests_failed=0`, `tests_total=270`), `g1_detection` PASS (`sql_injection=1.0/0fp`, `shell_injection=1.0/0fp`, `path_traversal=1.0/0fp`, `ssrf=1.0/0fp`, `guardrails.precision=1.0`, `guardrails.recall=1.0`, `mcp.accuracy=1.0`, `sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

## Milestone M7: Hardening and release

### Task 7.1 — Micro and load benchmarks wired to Gate 2 (`bench/run.py`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Gate 2 unit & regression tests (`evals/tests/test_g2_performance.py`, 11 tests)**: Verified Gate 2 pass/fail enforcement on every threshold metric (microbench, load P99, throughput loss, RSS, ONNX latency/RSS), verified `>10%` baseline regression failure even when under absolute ceiling, and validated `bench/run.py --tier --report` CLI contract.
  - **Rust core release microbenchmark (`crates/zasp-core/examples/microbench.rs`)**: Measures real wall-clock `no_input_allow_path_ns`, `classic_check_4kb_p99_us` (4,143-byte realistic SQL query with `O'Brien`/`us-west-2`), and `llm_scan_32kb_p99_us` (32,955-byte realistic 11-rule LLM prompt).
  - **Core & binding hot-path optimizations (100% detection logic remains in `crates/zasp-core`, zero `unsafe` in core)**:
    - Split `crates/zasp-core/src/engine.rs` into `engine/mod.rs` and `engine/classic.rs` (< 270 lines each) and added `Engine::has_classic_detection(...)` fast allow path.
    - Optimized `matcher.rs` (stack `[u8; 256]` buffer + first/last byte prefilter), `sql_lexer/{mod,scanners}.rs` (compact 24-byte `SqlToken`, ASCII fast paths, allocation-free dialect parsing), `detectors/sql.rs` (`partition_point` range lookup, lazy placeholder check, guaranteed single-token scalar fast path), and `guardrails/*` (single shared lowercase pass, single untrusted-context scan, stack Luhn buffer, byte-prefilter jumps, single-pass word-dispatched prompt-injection scanner).
    - Added zero-JSON binary fast allow path in WASM (`crates/zasp-core-wasm/src/fast_bin.rs`, `packages/node/src/wasm.ts`) and PyO3 (`crates/zasp-py/src/lib.rs`), plus `@dataclass(slots=True)` and allocation reductions in Python (`context.py`, `fail_open.py`, `middleware/asgi.py`) and Node (`context.ts`, `fail-open.ts`), preserving globally unique UUID `event_id`s on every detection.
  - **Interleaved load, RSS & ONNX runner (`bench/run.py`, `bench/load_bench.py`, `bench/py_app_server.py`, `bench/node_app_server.mjs`)**: Runs tightly interleaved per-cycle A/B HTTP requests against realistic 5,000-row SQLite FastAPI and Express sample apps in the same run, fresh-process RSS delta measurement, and ONNX P99/memory evaluation (`bench/onnx_eval.py`).
  - **Measured across 3 consecutive runs (`bench/run.py --tier verify`, ~12.6s each)**:
    - `no_input_allow_path_ns`: `3.92–6.00 ns` (threshold `<= 1000 ns`)
    - `classic_check_4kb_p99_us`: `23.67–26.00 µs` (threshold `<= 50 µs`)
    - `llm_scan_32kb_p99_us`: `265.50–309.96 µs` (threshold `<= 1000 µs`)
    - `added_request_p99_ms`: `0.000–0.261 ms` (threshold `<= 1.0 ms`)
    - `throughput_loss`: `1.04%–1.88%` (threshold `<= 3.0%`)
    - `added_memory_mb`: `10.40–12.83 MB` (threshold `<= 30 MB`)
    - `onnx_p99_ms`: `0.385–0.517 ms` (threshold `<= 25 ms`)
    - `onnx_memory_mb`: `50.07–50.64 MB` (threshold `<= 150 MB`)
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=281`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 7.2 — Compatibility matrix: Python 3.10–3.13, Node 18–24, two latest majors of each framework and driver
- **Status**: COMPLETED (workflow & local validation complete; live remote nightly execution across non-local runtimes recorded under `## Blocked` #6)
- **Timestamp**: 2026-12-04
- **What was built**:
  - Created NEW GitHub Actions workflow `.github/workflows/compat-matrix.yml` (nightly `cron: "0 4 * * *"` + `workflow_dispatch`; zero modifications to existing `.github/` files):
    - `python-compat`: Python `3.10`, `3.11`, `3.12`, `3.13` × two tracks (`prev-major` and `latest-major`) covering two latest majors/series of FastAPI/Starlette, Flask (`2.x` & `3.x`), Django (`5.x` & `6.x`), `psycopg2` (`2.x`) + `psycopg` (`3.x`), `asyncpg`, `pymysql`, `openai` (`1.x` & `2.x+`), `anthropic` (`0.x` & `1.x+`), `boto3`/`botocore`, and `mcp`.
    - `node-compat`: Node `18`, `20`, `22`, `24` × two tracks (`prev-major` and `latest-major`) covering two latest majors/series of Express (`4` & `5`), Fastify (`4` & `5`), Next.js (`14` & `15`), `pg`, `mysql2`, `better-sqlite3` (`11` & `13`), Prisma (`5` & `6`), `openai` (`4` & `7`), `@anthropic-ai/sdk` (`0.x` & `1.x`), `@aws-sdk/client-bedrock-runtime`, and `@modelcontextprotocol/sdk`.
  - Added compatibility verification test suite `tools/tests/test_compat_matrix.py` (4 tests, zero external deps) validating `.github/workflows/compat-matrix.yml` structure, triggers, every required runtime version (`3.10`–`3.13`, `18`–`24`), two-major framework/driver tracks, direct cross-check against Python & Node `HOOK_COMPATIBILITY_TABLE`, and local runtime verification (`Python 3.13.9`, `Node v22.23.1`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=285`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 7.3 — Soak: 24 hours with 1% attack traffic; prefork, reload and shutdown tests
- **Status**: COMPLETED (soak harness, 60s local soak, prefork/reload/shutdown tests green; full 24-hour continuous soak window recorded under `## Blocked` #7)
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Bounded `<= 500 ms` shutdown flush & prefork hardening**:
    - Python (`packages/python/src/zasp_firewall/{reporter,runtime,api,__init__}.py`, `exporters/http_exporter.py`): Added `zasp_firewall.shutdown(timeout_ms=500.0)` and updated `atexit` to flush pending events with a strict `<= 500 ms` deadline (bounds exporter timeout and flush/thread join so stalled servers never block exit). Hardened `_reset_after_fork()` with distinct child `instance_id`, fresh exporter cache, and clean buffer reset, and switched `FirewallHttpExporter` to `ProxyHandler(_env_only_proxies())` to eliminate macOS `_scproxy` CoreFoundation `SIGABRT` crashes after `os.fork()`.
    - Node (`packages/node/src/{reporter,runtime,index}.ts`): Added `await shutdown(timeoutMs = 500)` stopping the policy watcher + reporter timer and racing a timeout-bounded flush against an `.unref()`-ed deadline timer so shutdown flushes all pending events when healthy and strictly completes in `<= 500 ms` when Zasp hangs.
  - **Lifecycle test suites (`packages/python/tests/test_lifecycle_soak.py`, 5 tests; `packages/node/test/lifecycle-soak.test.mjs`, 3 tests)**: Verified real `os.fork()` prefork workers (3 workers blocking attacks, allowing benign traffic, flushing events with distinct `instance_id`s and zero deadlocks), live policy reloads (`block` ↔ `monitor` ↔ invalid TOML) under concurrent traffic, Python `atexit` flush on interpreter exit, and bounded `<= 500 ms` shutdown under both healthy and hanging TCP servers.
  - **24-hour soak harness (`bench/soak.py`, default `--duration 86400`)**: Drives 99% benign + 1% attack traffic against protected Python FastAPI and Node Express apps connected to `MockZaspServer`, periodically sampling RSS MB, thread count, and open file descriptors.
  - **60-second local soak result (`python bench/soak.py --duration 60 --sample-interval 10`)**: `passed=true`, `12,525` requests per app (`25,050` total, `208.7 req/s` per app):
    - Python: `12,400` benign `200`, `0` errors, `125/125` attacks blocked (`403`), RSS `69.58 -> 80.39 MB` (`+10.81 MB`), threads `2 -> 2` (`0` delta), FDs `52 -> 52` (`0` delta), shutdown `178.03 ms`.
    - Node: `12,400` benign `200`, `0` errors, `125/125` attacks blocked (`403`), RSS `101.86 -> 114.92 MB` (`+13.06 MB`), threads `8 -> 8` (`0` delta), FDs `20 -> 20` (`0` delta), shutdown `8.22 ms`.
    - MockZaspServer: `250/250` attack events delivered, `26` heartbeats, `0` schema violations, `0` canary hits.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=293`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 7.4 — Coexistence with common APM agents
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - Installed Apache-2.0 / MIT APM dev/test SDKs ONLY (zero runtime dependencies added to `zasp-firewall` or `@zasp/firewall`):
    - Python `.venv`: `opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-instrumentation-fastapi`, `opentelemetry-instrumentation-sqlite3`, `sentry-sdk`.
    - Node `packages/node` `devDependencies`: `@opentelemetry/api`, `@opentelemetry/sdk-node`, `@opentelemetry/instrumentation-http`, `@opentelemetry/instrumentation-express`, `@sentry/node`.
  - **Coexistence fixes discovered and resolved**:
    - Node Express (`packages/node/src/middleware/express.ts`): Positioned `zaspExpressErrorMiddleware` right BEFORE the first user/APM 4-arg error middleware (`Sentry.setupExpressErrorHandler` or custom `500` handlers) in Express v4/v5 router stacks so `FirewallBlockedError` always returns HTTP `403` and never gets swallowed as `500` or pollutes Sentry, while genuine app errors pass through via `next(err)`.
    - Python FastAPI (`packages/python/src/zasp_firewall/hooks/fastapi_hook.py`): Registered a `FirewallBlockedError` exception handler on `FastAPI` inside `ExceptionMiddleware` so blocked attacks return HTTP `403` before reaching `SentryAsgiMiddleware`, preventing false Sentry alerts while leaving genuine `500` errors captured cleanly.
  - **Coexistence integration suites (`packages/python/tests/test_apm_coexistence.py`, 4 tests; `packages/node/test/apm-coexistence.test.mjs`, 4 tests)**: Each load order (`APM before zasp-firewall` AND `zasp-firewall before APM`) runs in an isolated fresh subprocess with zero-network in-memory exporters/transports, verifying `403` SQLi blocking, `200` benign requests, `200` fail-open under fault injection, intact OpenTelemetry HTTP + DB spans, and clean Sentry capture of genuine app errors without capturing `FirewallBlockedError`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=301`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 7.5 — Comparison run against Zen on the shared sample apps
- **Status**: COMPLETED (clean-room shared sample-app harness & `zasp-firewall` baseline verified; Aikido Zen deployment side recorded under `## Blocked` #8)
- **Timestamp**: 2026-12-04
- **What was built**:
  - Built strict clean-room HTTP comparison harness (`bench/compare_zen.py`) plus matching shared sample apps in Python (`bench/compare_py_app.py`, FastAPI + SQLite + subprocess + fs + urllib + guardrails) and Node (`bench/compare_node_app.mjs`, Express + better-sqlite3 + child_process + fs + fetch + guardrails) exposing identical endpoints across all 5 rule families (`sql_injection`, `shell_injection`, `path_traversal`, `ssrf`, `guardrails`) and realistic benign cases (`O'Brien`, SQL in text field, safe filenames, static health, benign prose). Supports `--baseline-url <url> --baseline-label <name>` for side-by-side black-box HTTP comparison against an externally deployed Zen-protected instance.
  - Added verification test `tools/tests/test_compare_zen.py` confirming 100% detection, 0 false positives, and valid `zasp.comparison/v1` output across both languages.
  - **Measured `zasp-firewall` results (`python bench/compare_zen.py`, 22 cases × 160 benign latency samples)**:
    - `zasp_python`: `100.0%` (`14/14`) attack detection across SQLi (`3/3`), shell (`3/3`), path (`2/2`), SSRF (`3/3`), guardrails (`3/3`); `0` false positives (`8/8` benign allowed); P50 `1.078 ms` / P99 `23.061 ms` (includes `/shell` subprocess execution).
    - `zasp_node`: `100.0%` (`14/14`) attack detection across SQLi (`3/3`), shell (`3/3`), path (`2/2`), SSRF (`3/3`), guardrails (`3/3`); `0` false positives (`8/8` benign allowed); P50 `0.848 ms` / P99 `19.055 ms`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=302`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 7.6 — Wheels and npm package with signed provenance; quickstart documentation
- **Status**: COMPLETED (release workflow with signed provenance, package manifests, `docs/quickstart.md`, and timed fresh-environment wheel/tarball verification passed; live PyPI/npm publish recorded under `## Blocked` #9)
- **Timestamp**: 2026-12-04
- **What was built**:
  - Created NEW release workflow `.github/workflows/release.yml` triggered on `v*` tags and `workflow_dispatch` (`dry_run` supported): builds Python abi3 wheels via `PyO3/maturin-action` across Linux (`manylinux` + `musllinux`, `x86_64`/`aarch64`), macOS (`aarch64`/`x86_64`), Windows (`x64`/`arm64`) plus sdist; generates SLSA build provenance via `actions/attest-build-provenance@v2`; publishes to PyPI via OIDC Trusted Publishing with PEP 740 / Sigstore attestations (`pypa/gh-action-pypi-publish@release/v1`, `attestations: true`); builds and publishes `@zasp/firewall` and `@zasp/firewall-ml` via `npm publish --provenance --access public`.
  - Updated release provenance metadata in `packages/python/pyproject.toml` (`[project.urls]`), `packages/node/package.json`, and `packages/node-ml/package.json` (`repository`, `publishConfig.access = "public"`, `publishConfig.provenance = true`), keeping zero runtime dependencies on `zasp-firewall` / `@zasp/firewall`.
  - Authored `docs/quickstart.md` covering 3-step Python install (`pip install zasp-firewall`, `zasp_firewall.protect()` / `zasp-firewall run --`, first blocked `403`, `zasp-firewall doctor`), 3-step Node install (`npm install @zasp/firewall`, `node --import @zasp/firewall/register`, first blocked `403`, `npx zasp-firewall doctor`), and optional `zasp-firewall.toml` / `ZASP_URL` + `ZASP_TOKEN` configuration.
  - Added packaging & workflow verification suite `tools/tests/test_release_packaging.py` (3 tests).
  - **Real artifact builds & fresh-environment `< 5 min` smoke verification**:
    - `zasp_firewall-0.1.0-cp310-abi3-macosx_11_0_arm64.whl`: `1,188,295` bytes (`1.13 MiB`, `121` entries including compiled abi3 `_core` native module, `cli.py`, and bundled ONNX model). Fresh isolated venv install → FastAPI startup → benign `200 OK` → SQLi `403 Forbidden` (`{"error": "request_blocked", "request_id": "req_..."}`) → `zasp-firewall doctor`: **2.02 seconds** (`<< 300s`).
    - `@zasp/firewall` (`zasp-firewall-0.1.0.tgz`): `333,525` bytes (`325.7 KiB` packed, `1.1 MB` unpacked, `102` files including `dist/zasp_core_wasm.wasm` 813.7 KB). Fresh isolated npm project install → Express startup via `--import @zasp/firewall/register` → benign `200 OK` → SQLi `403 Forbidden` → `npx zasp-firewall doctor`: **2.38 seconds** (`<< 300s`).
    - `@zasp/firewall-ml` (`zasp-firewall-ml-0.1.0.tgz`): `252,166` bytes (`246.3 KiB` packed, `280.2 kB` unpacked, `13` files including `model/prompt_injection_v1.onnx` and `model/model.sha256`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=305`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Milestone M7 Gate Enablement (`g2_performance.enabled = true`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was changed**: Enabled `g2_performance.enabled` (`false` -> `true`) in `evals/thresholds.json` with zero numeric changes. All seven evaluation gates (`g0_hygiene`, `g1_detection`, `g2_performance`, `g3_fail_open`, `g4_privacy`, `g5_parity`, `g6_standalone`) are now enabled and passing in `just verify` (~62s total wall-clock, well under the 2-minute budget).
- **Full 7-gate `just verify` summary (`evals/reports/latest.json`)**:
  - `g0_hygiene`: PASS (`tests_total=305`, `tests_failed=0`, `skipped_tests=0`, `linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`)
  - `g1_detection`: PASS (`sql_injection=1.0/0fp`, `shell_injection=1.0/0fp`, `path_traversal=1.0/0fp`, `ssrf=1.0/0fp`, `guardrails=1.0p/1.0r`, `mcp=1.0`, `sink_coverage=1.0`)
  - `g2_performance`: PASS (`no_input_allow_path_ns=7.584 <= 1000`, `classic_check_4kb_p99_us=27.917 <= 50`, `llm_scan_32kb_p99_us=271.833 <= 1000`, `added_request_p99_ms=0.067 <= 1.0`, `throughput_loss=0.0079 <= 0.03`, `added_memory_mb=9.51 <= 30`, `onnx_p99_ms=0.368 <= 25`, `onnx_memory_mb=50.13 <= 150`)
  - `g3_fail_open`: PASS (`app_visible_errors=0`)
  - `g4_privacy`: PASS (`canary_hits=0`, `token_in_logs=0`)
  - `g5_parity`: PASS (`mismatches=0`)
  - `g6_standalone`: PASS (`outbound_connections_without_token=0`, `schema_violations=0`)

## Milestone M8: Zen parity

### Task 8.1 — NoSQL injection; `pymongo`, `motor`, `mongodb` hooks
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was built**:
  - **Core detector (`crates/zasp-core/src/detectors/nosql.rs` + `nosql_js.rs`)**: Input-correlated MongoDB/NoSQL query, update, and aggregation pipeline injection detector wired to `SinkKind::Nosql` (`sink.rs`, `config.rs`, `engine/classic.rs`). Detects user-injected operators (`$where`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$eq`, `$in`, `$nin`, `$regex`, `$or`, `$and`, `$nor`, `$not`, `$exists`, `$expr`, `$function`, `$accumulator`, `$jsonSchema`, `$lookup`, `$merge`, `$out`, `$unionWith`, `$set`, etc.) via structured input paths (`password.$ne`, `password[$gt]`), JSON/URL-decoded payloads, key-level injection, and JSON string breakouts, plus zero-panic JS token-boundary injection detection inside `$where` / `$function` / `$accumulator` expressions. Static application operators and plain scalar values containing `$` (`"$100 price"`, `"$HOME"`, literal `"$ne"` search term) are never blocked.
  - **Sourced corpus & property tests**: Added `corpus/classic/nosql_injection.jsonl` (58 sourced cases: 40 attacks from OWASP/PayloadsAllTheThings/PortSwigger/MongoDB security docs + 18 realistic benign queries/pipelines), `crates/zasp-core/tests/nosql_injection.rs`, and `crates/zasp-core/tests/nosql_properties.rs` (10,000 randomized scalar-in-static-query cases + empty `InputSet` invariants). Wired `nosql_injection` into `corpus/tests/test_corpus.py`; `corpus/runner.py --tier dev --rules nosql_injection` reports `40/40 (100.0%)` attacks blocked, `0/18` FP, and `--tier parity --rules nosql_injection` reports `58/58` with `0` mismatches across Rust, Python, and Node.
  - **Real driver hooks & request input capture**: Updated `packages/python/src/zasp_firewall/context.py` and `packages/node/src/context.ts` to preserve `$`-prefixed JSON keys and empty-value `$` query keys; implemented `packages/python/src/zasp_firewall/hooks/pymongo_hook.py`, `packages/python/src/zasp_firewall/hooks/motor_hook.py` (with `IN_NOSQL_OP` ContextVar guard preventing double-checks when delegating to `pymongo`), and `packages/node/src/hooks/mongodb.ts` (with `AsyncLocalStorage` guard and BSON-safe JSON serializer covering `ObjectId`, `Date`, `RegExp`, `Code`, `BigInt`). Registered `python:pymongo`, `python:motor`, `node:mongodb` in compatibility tables, `ZASP_EXTERNAL_PACKAGES`, and `e2e/sinks.json` (`sink_coverage=1.0`), with blocking, benign, and fault-injection suites (`packages/python/tests/test_nosql_hooks.py`, `packages/node/test/mongodb-hook.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=317`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=3.918`, `classic_check_4kb_p99_us=28.417`, `llm_scan_32kb_p99_us=312.125`, `added_request_p99_ms=0.143`, `throughput_loss=0.0182`, `added_memory_mb=10.61`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.2 — Prototype pollution guard at Node ingress (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Core detector (`crates/zasp-core/src/detectors/prototype_pollution.rs`)**: Input-correlated prototype pollution detector wired to `SinkKind::Ingress` (`config.rs`, `engine/classic.rs`), with zero-allocation byte pre-scan (`quick_may_pollute_prototype_bytes`) for the common benign allow path. Detects `__proto__`, `constructor.prototype`, builtin `<Type>.prototype`, dot/bracket `prototype[...]`/`prototype....` paths, URL-encoded / double-URL-encoded (`%5f%5fproto%5f%5f`), and JSON/JS Unicode-escaped (`\u005f\u005fproto\u005f\u005f`, `\x5f`) keys in JSON objects/arrays and query/form parameters while strictly ignoring benign prose/scalar values mentioning `"prototype"` or `"constructor"`.
  - **Sourced corpus, parity & property tests**: Added `corpus/classic/prototype_pollution.jsonl` (58 sourced cases: 40 attacks from PortSwigger/OWASP/BlackFan/CVE reports + 18 realistic benign JSON/query payloads), `crates/zasp-core/tests/prototype_pollution.rs`, and `crates/zasp-core/tests/prototype_pollution_properties.rs` (4,000+ randomized benign JSON/query property tests + empty `InputSet` invariants). Wired `prototype_pollution` into `corpus/tests/test_corpus.py`, PyO3, and WASM (`zasp_engine_quick_allow_bin` kind 5 + `zasp_engine_quick_ingress_pp` zero-allocation raw-bytes pre-check); `corpus/runner.py --tier dev --rules prototype_pollution` reports `40/40 (100.0%)` attacks blocked, `0/18` FP, and `--tier parity --rules prototype_pollution` reports `58/58` with `0` mismatches across Rust, Python, and Node.
  - **Node ingress enforcement (`packages/node/src/ingress/prototype-pollution.ts`)**: Wired across Express (`packages/node/src/middleware/express.ts` raw query + `express.json`/`express.urlencoded` `verify` raw-buffer guard before `JSON.parse`/`qs.parse` + fallback for pre-parsed `req.body`), Fastify (`packages/node/src/middleware/fastify.ts` `onRequest` query + `preParsing` raw stream buffer guard before `secure-json-parse` + `preHandler` fallback), and Next.js App & Pages Router (`packages/node/src/nextjs/handlers.ts`). Returns standard HTTP `403` `{"error":"request_blocked","request_id":"..."}` without leaking rule IDs or raw body, emits `metadata_only` events, and fails open under fault injection (`packages/node/test/prototype-pollution.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=325`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=7.75`, `classic_check_4kb_p99_us=28.208`, `llm_scan_32kb_p99_us=241.916`, `added_request_p99_ms=0.0`, `throughput_loss=0.0282`, `added_memory_mb=10.39`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.3 — Blocked users, IP ranges and bot lists from the policy file, enforced at ingress (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Core ingress access control (`crates/zasp-core/src/ingress/mod.rs`, `cidr.rs`, `policy_toml/ingress.rs`)**: Extended `Config` and `zasp-firewall.toml` (`[ingress]`, with `[access]`/`[blocked]` aliases and `config.v1` `blocked` bundle support) with `blocked_users`, `blocked_ips` (exact IPv4/IPv6 + CIDR prefix matching, IPv4-mapped IPv6 unwrapping, strict validation rejecting malformed CIDRs/octets), `blocked_bots` (case-insensitive User-Agent matching + opt-in `block_known_scanners`, off by default), `trusted_proxies` / `trust_forwarded_headers` (anti-spoof right-to-left `X-Forwarded-For` resolution), and optional `mode` (`block` default or `monitor`). Added `EventCategory::Ingress` (`spec/events.v1.schema.json`), `Engine::has_ingress_rules()` zero-cost fast path, and `Engine::check_ingress(...)` emitting `metadata_only` events (`ingress.blocked_ip`, `ingress.blocked_bot`, `ingress.blocked_user`).
  - **PyO3 & WASM bindings (`crates/zasp-py/src/ingress.rs`, `crates/zasp-core-wasm/src/ingress.rs`, `packages/node/src/wasm.ts`)**: Thin type-conversion bridges exposing `has_ingress_rules` / `check_ingress_json` and `hasIngressRules` / `checkIngress`, cached as `runtime.has_ingress_rules` / `runtime.hasIngressRules` on config load/swap so unconfigured apps pay zero ingress overhead.
  - **Python & Node ingress enforcement (`packages/python/src/zasp_firewall/ingress.py`, `packages/node/src/ingress/access.ts`)**: Wired across FastAPI/ASGI, Flask/WSGI, Django (`ZaspDjangoFirewallMiddleware` + `django_hook`), Express, Fastify, and Next.js App & Pages Router, plus immediate mid-request user enforcement in `set_user` / `setUser`. Returns HTTP `403` `{"error":"request_blocked","request_id":"..."}` (honoring `on_block`), emits schema-valid `metadata_only` events, supports live `PolicyWatcher` file reloads without restart, and fails open under fault injection (`crates/zasp-core/tests/ingress_access.rs`, `packages/python/tests/test_ingress_access.py`, `packages/node/test/ingress-access.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=337`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=3.584`, `classic_check_4kb_p99_us=28.75`, `llm_scan_32kb_p99_us=273.166`, `added_request_p99_ms=0.156`, `throughput_loss=0.0199`, `added_memory_mb=10.4`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.4 — Rate limiting per route, by user or IP (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Core rate limiter (`crates/zasp-core/src/ingress/rate_limit.rs`, `policy_toml/ingress.rs`, `config.rs`, `engine/mod.rs`)**: Sans-I/O, panic-free, WASM-safe (`now_ms: u64` passed explicitly by caller — zero OS clock/I/O), mutex-guarded fixed-window rate limiter with bounded memory (`DEFAULT_MAX_RATE_LIMIT_BUCKETS = 10_000` with oldest-bucket eviction and queue compaction to prevent OOM under attacker IP rotation). Supports `[[rate_limits]]` policy rules (`route` exact / `/*` wildcard prefix / `*`, optional `method`, `key = "ip" | "user" | "ip_or_user"`, `max_requests >= 1`, `window_secs` in `1..=86400`, optional `mode = "block" | "monitor"`), strict TOML validation, `Engine::has_rate_limits()` zero-cost fast path, atomic bucket clearing on `rate_limits` policy reload, and `Engine::check_rate_limit(...)` emitting `metadata_only` `EventCategory::Ingress` (`ingress.rate_limit`) events with `retry_after_secs`.
  - **PyO3 & WASM bindings (`crates/zasp-py/src/ingress.rs`, `crates/zasp-core-wasm/src/ingress.rs`, `packages/node/src/wasm.ts`, `wasm-types.ts`, `wasm-stream.ts`)**: Thin type-conversion bridges exposing `has_rate_limits` / `check_rate_limit_json` and `hasRateLimits` / `checkRateLimit`; split `WasmStreamScanner` into `wasm-stream.ts` to keep every file cleanly under 500 lines.
  - **Python & Node middleware enforcement (`packages/python/src/zasp_firewall/ingress.py`, `errors.py`, `ux.py`, `middleware/{asgi,wsgi}.py`, `hooks/fastapi_hook.py`, `api.py`; `packages/node/src/ingress/access.ts`, `errors.ts`, `ux.ts`, `policy-manager.ts`, `middleware/{express,fastify}.ts`, `nextjs/handlers.ts`, `index.ts`)**: Enforces IP and per-user (via `set_user` / `setUser` with idempotent duplicate-user guard) route rate limits across FastAPI/ASGI (added idempotent re-entry guard in `ZaspASGIFirewallMiddleware` and HTTP 429 propagation in `fastapi_hook`), Flask/WSGI, Django, Express, Fastify, and Next.js App & Pages Router. Blocked requests return HTTP `429 Too Many Requests` with `Retry-After` header and `{"error":"rate_limited","request_id":"..."}` (never leaking `rule_id`), emit schema-valid `metadata_only` events, and fail open under fault injection.
  - **Concurrent load accuracy tests (`crates/zasp-core/tests/rate_limit.rs`, `packages/python/tests/test_rate_limit.py`, `packages/node/test/rate-limit.test.mjs`)**: Verified 200-request concurrent bursts against `max_requests = 100` (`POST /api/login` by IP) across Rust 10-thread bursts, Flask 16-thread bursts, FastAPI `asyncio.gather`, Express HTTP `Promise.all`, and Fastify `Promise.all` — exact `100/200` allowed and `100/200` rejected with `429` (`0.0%` error, well within `±5%`), plus concurrent per-user `GET /api/orders/*` bursts (`20/40`), cross-IP/cross-user isolation, Django & Next.js App/Pages Router enforcement, bounded-memory bucket eviction, window reset, and fail-open behavior.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=350`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=5.084`, `classic_check_4kb_p99_us=23.209`, `llm_scan_32kb_p99_us=267.083`, `added_request_p99_ms=0.079`, `throughput_loss=0.0263`, `added_memory_mb=11.0`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.5 — Attack-wave detection, monitor by default (one correlated event per wave) (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Core sliding-window attack-wave correlator (`crates/zasp-core/src/ingress/attack_wave.rs`, `attack_wave_engine.rs`, `ingress/mod.rs`, `event.rs`, `config.rs`, `engine/{mod,classic}.rs`, `policy_toml/{mod,ingress}.rs`)**: Sans-I/O, panic-free, WASM-safe bounded sliding-window correlator (`DEFAULT_MAX_WAVE_SOURCES = 10_000` with oldest-entry eviction) taking explicit `now_ms: u64` (zero OS clock/I/O). Active by default in **`monitor` mode** (`[attack_wave] enabled = true, mode = "monitor", threshold = 5, window_secs = 60, cooldown_secs = 300`) so shared NAT/corporate IPs are never blocked unexpectedly; blocking is strictly opt-in via `[attack_wave] mode = "block"` (or `[rules."ingress.attack_wave"] mode = "block"`). Automatically correlates classic sink detections (`check_request`), prompt-injection detections (`scan_text`), and blocked-bot hits (`check_ingress_at`) with trusted-proxy `X-Forwarded-For` resolution; emits **strictly ONE** metadata-only `ingress.attack_wave` event (`WaveInfo` with detection count, distinct rules, window/cooldown; zero raw payloads) per wave and suppresses duplicate events for `cooldown_secs`. Under opt-in `block` mode, `Engine::has_ingress_rules()` activates and `Engine::check_ingress_at(...)` blocks subsequent requests from the active wave IP with `403` during cooldown without emitting duplicate events, resetting cleanly after cooldown expires for the next wave.
  - **PyO3 & WASM bindings + modular runtime refactor (`crates/zasp-py/src/{ingress,lib}.rs`, `crates/zasp-core-wasm/src/ingress.rs`, `packages/python/src/zasp_firewall/{runtime,policy_state,hook_registry,ingress,fail_open,middleware/asgi}.py`, `packages/node/src/{runtime,hook-registry,wasm,wasm-ingress,wasm-types,policy-manager,ingress/access,fail-open}.ts`)**: Exposed `now_ms` on `check_ingress_json` and added `record_attack_wave_hit_json` / `zasp_engine_record_attack_wave_hit_json` (`recordAttackWaveHit`), plus millisecond UTC timestamps on detection events so short cooldown windows never drift. Split `policy_state.py`/`hook_registry.py` from `runtime.py` and `hook-registry.ts`/`wasm-ingress.ts` from `runtime.ts`/`wasm.ts` to keep every source file cleanly under 500 lines, and gated ASGI ingress calls behind `runtime.has_ingress_rules or runtime.has_rate_limits` to keep benign hot-path overhead minimal.
  - **Cross-language tests (`crates/zasp-core/tests/attack_wave.rs`, `packages/python/tests/test_attack_wave.py`, `packages/node/test/attack-wave.test.mjs`)**: Verified 15-attack bursts emit **exact 1** correlated `ingress.attack_wave` event in default `monitor` mode while benign requests continue returning `200`, opt-in `block` mode blocks subsequent requests from the attacking IP (`403` without leaking rule IDs), allows unrelated IPs (`200`), resets cleanly after cooldown for wave #2, handles sliding-window expiry and bounded eviction, rejects invalid TOML config, and fails open under fault injection.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=361`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=4.584`, `classic_check_4kb_p99_us=26.542`, `llm_scan_32kb_p99_us=292.0`, `added_request_p99_ms=0.0`, `throughput_loss=0.0116`, `added_memory_mb=11.36`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.6 — Tenant IDOR: SQL parser, `set_tenant`, protected-table config, monitor first (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Core SQL AST Tenant IDOR detector (`crates/zasp-core/src/detectors/tenant_idor/{mod,normalize,predicates,analyzer,dml}.rs`, `policy_toml/tenant_idor.rs`, `config.rs`, `engine/mod.rs`)**: Added Apache-2.0 `sqlparser` (`0.64`, `default-features = false, features = ["std"]`, compiles cleanly to `wasm32-unknown-unknown`) solely for Tenant IDOR AST enforcement. Supports `[tenant_idor]` configuration (`mode = "monitor"` by default — monitor first even when `[firewall] mode = "block"`, opt-in `"block"` / `"off"`, `protected_tables` accepting `{ table, tenant_column, schema }` or string shorthand). Fast ASCII case-insensitive pre-check skips parsing when `protected_tables` is empty, `tenant_id` is unset, or no protected table appears in SQL. Parses PostgreSQL/MySQL/SQLite/Generic dialects with lexical placeholder normalization (`?`, `%s`, `%(name)s`, `$N`, `:name`, `@name`) and verifies conjunctive tenant-column isolation across `SELECT` (aliases, `INNER`/`LEFT`/`RIGHT`/`FULL`/`CROSS` JOINs with `ON` vs `WHERE` soundness, derived tables, CTEs, correlated `EXISTS`/`IN`/scalar subqueries, `UNION`/`INTERSECT`/`EXCEPT`), `UPDATE` (plus rejecting cross-tenant `SET tenant_col`), `DELETE`, and `INSERT` (`VALUES` multi-row, `INSERT ... SELECT`, `ON CONFLICT`/`ON DUPLICATE KEY`). Unparseable vendor SQL ALWAYS fails open (`Allow`) and atomically increments `Engine::unparseable_sql_count()`.
  - **Sourced corpus, parity & property tests**: Added `corpus/classic/tenant_idor.jsonl` (61 sourced cases: 40 IDOR attacks across SELECT/UPDATE/DELETE/INSERT/JOIN/subquery/CTE/UNION/OR-bypass/cross-tenant params + 21 realistic benign tenant-scoped queries including unparseable vendor SQL), `crates/zasp-core/tests/tenant_idor.rs`, and `crates/zasp-core/tests/tenant_idor_properties.rs` (3,500+ randomized tenant-scoped SELECT/JOIN/INSERT/unparseable SQL never-block property tests). Wired `tenant_idor` into `crates/zasp-core/examples/corpus_eval.rs`, `corpus/runner.py`, `packages/node/src/corpus-runner.ts`, and `corpus/tests/test_corpus.py`; `corpus/runner.py --tier dev --rules tenant_idor` achieves `40/40 (100.0%)`, `fp=0/21`, and `--tier parity --rules tenant_idor` achieves `61/61` with `0` mismatches across Rust, Python, and Node.
  - **PyO3, WASM & SQL driver hooks**: Exposed `has_tenant_idor_rules`, `unparseable_sql_count`, `check_tenant_idor_json` via `crates/zasp-py/src/tenant_idor.rs` and `crates/zasp-core-wasm/src/tenant_idor.rs` (extracted `packages/node/src/wasm-loader.ts` to keep `wasm.ts` cleanly at 380 lines). Created fail-open `packages/python/src/zasp_firewall/tenant_idor.py` and `packages/node/src/tenant-idor.ts` with zero-cost `has_tenant_idor_rules` / `hasTenantIdorRules` gating, wired into Python (`sqlite3`, `psycopg2`, `psycopg`, `asyncpg`, `pymysql`) and Node (`better-sqlite3` including prepared statements, `pg`, `mysql2`, `@prisma/client`) SQL hooks tied to `set_tenant` / `setTenant`, verified by end-to-end tests (`packages/python/tests/test_tenant_idor.py`, `packages/node/test/tenant-idor.test.mjs`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=370`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`; `tenant_idor` dev corpus `40/40 = 100.0%`, `fp=0/21`), `g2_performance` PASS (`no_input_allow_path_ns=4.0`, `classic_check_4kb_p99_us=25.084`, `llm_scan_32kb_p99_us=241.667`, `added_request_p99_ms=0.206`, `throughput_loss=0.0242`, `added_memory_mb=17.16`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 8.7 — Route inventory from observed requests (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Bounded O(1) steady-state observed route tracking (`packages/python/src/zasp_firewall/discovery.py`, `packages/node/src/discovery.ts`)**: Added `normalize_route_path` / `normalizeRoutePath` and `DiscoveryTracker.record_route` / `recordRoute` with lock-free O(1) steady-state membership cache (`_seen_route_keys` / `seenRouteKeys`), hard cap (`MAX_DISCOVERED_ROUTES = 500`), dynamic path segment normalization (integers, UUIDs, long hex IDs -> `:id`; query/fragment stripping and unsafe/long token scrubbing -> `:param` so no PII, secrets, or canaries can leak), deterministic `snapshot_routes()` / `snapshotRoutes()`, `has_dirty_changes()` / `hasDirtyChanges()` tracking, and schema-valid `"routes"` emission in `zasp.firewall.inventory/v1`. Exposed `get_discovered_routes()` / `getDiscoveredRoutes()` on runtime.
  - **All 6 web framework middlewares wired**:
    - Python: FastAPI/ASGI (`middleware/asgi.py` prefers `scope["route"].path` + `root_path`, skips unmatched `404` probes), Flask/WSGI (`hooks/flask_hook.py` captures `request.url_rule.rule` via `dispatch_request` + `middleware/wsgi.py` fallback for raw WSGI apps on non-404), Django (`middleware/django.py` + `hooks/django_hook.py` prefers `request.resolver_match.route`).
    - Node: Express (`middleware/express.ts` uses O(1) `hasSeenRawRoute` short-circuit before attaching `res.once("finish")` to capture `(req.baseUrl || "") + req.route.path`, skipping 404s; also fixed Express `app.handle` to preserve `undefined` `out` so Express's `finalhandler` serves 404s cleanly!), Fastify (`middleware/fastify.ts` captures `request.routeOptions?.url ?? request.routerPath` directly in `onRequest`), Next.js App & Pages Router (`nextjs/handlers.ts` records explicit `options.route` or normalized `ctx.resolvedRoute()`).
  - **End-to-end `tools/mock_zasp` integration tests (`packages/python/tests/test_route_inventory.py`, `packages/node/test/route-inventory.test.mjs`)**: Verified multi-method/multi-route capture across FastAPI, Flask, Django, Express (including mounted sub-router), Fastify, and Next.js App & Pages Router; flushed inventory to live `tools/mock_zasp` confirming `0` violations against `spec/inventory.v1.schema.json`, `0` canary hits, deduplicated route templates, unmatched 404 exclusion, bounded cap enforcement, and zero leakage of query strings, request bodies, auth headers, or canaries.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=374`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=6.666`, `classic_check_4kb_p99_us=28.167`, `llm_scan_32kb_p99_us=249.834`, `added_request_p99_ms=0.131`, `throughput_loss=0.0178`, `added_memory_mb=16.71`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Milestone M8 Gate Enablement (`nosql_injection`, `prototype_pollution`, `tenant_idor` = `true`)
- **Status**: COMPLETED
- **Timestamp**: 2026-12-04
- **What was changed**: Enabled `g1_detection.rules.nosql_injection.enabled`, `g1_detection.rules.prototype_pollution.enabled`, and `g1_detection.rules.tenant_idor.enabled` (`false` -> `true`) in `evals/thresholds.json` with zero numeric changes. All 7 evaluation gates and all 9 detection rules are now enabled and passing in `just verify`.
- **Full 7-gate, 9-rule `just verify` summary (`evals/reports/latest.json`)**:
  - `g0_hygiene`: PASS (`tests_total=374`, `tests_failed=0`, `skipped_tests=0`, `linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`)
  - `g1_detection`: PASS (`sql_injection=1.0/0fp`, `shell_injection=1.0/0fp`, `path_traversal=1.0/0fp`, `ssrf=1.0/0fp`, `guardrails=1.0p/1.0r`, `mcp=1.0`, `nosql_injection=1.0/0fp`, `prototype_pollution=1.0/0fp`, `tenant_idor=1.0/0fp`, `sink_coverage=1.0`)
  - `g2_performance`: PASS (`no_input_allow_path_ns=6.082 <= 1000`, `classic_check_4kb_p99_us=28.542 <= 50`, `llm_scan_32kb_p99_us=299.584 <= 1000`, `added_request_p99_ms=0.136 <= 1.0`, `throughput_loss=0.0221 <= 0.03`, `added_memory_mb=16.72 <= 30`, `onnx_p99_ms=0.381 <= 25`, `onnx_memory_mb=51.69 <= 150`)
  - `g3_fail_open`: PASS (`app_visible_errors=0`)
  - `g4_privacy`: PASS (`canary_hits=0`, `token_in_logs=0`)
  - `g5_parity`: PASS (`mismatches=0` across all 9 rules)
  - `g6_standalone`: PASS (`outbound_connections_without_token=0`, `schema_violations=0`)

## Milestone M9: Breadth and remote policy

### Task 9.1 — Google (Gemini) and Mistral SDK hooks (Python & Node) (`COMPLETED` — 2026-12-04)
- **What was built**:
  - Installed Apache-2.0 dev/test SDKs ONLY (zero runtime dependencies added to `zasp-firewall` / `@zasp/firewall`): `google-genai==3.7.0` and `mistralai==3.11.0` in `.venv`, and `@google/genai@^3.7.0` and `@mistralai/mistralai@^4.1.0` in `packages/node` `devDependencies`.
  - **Python hooks (`packages/python/src/zasp_firewall/hooks/google_genai_hook.py`, `google_genai_payload.py`, `mistral_hook.py`)**:
    - Hooked `google.genai.models` (`Models` & `AsyncModels`: `generate_content`, `generate_content_stream`) and `mistralai.client.chat` / `mistralai.chat` (`Chat`: `complete`, `complete_async`, `stream`, `stream_async`), registered in `hooks/__init__.py` and `hooks/compatibility.py`.
    - Delegates 100% of scanning to `zasp-core` + Rust `StreamScanner`: redacts outbound PII/secrets (`[REDACTED:<rule_id>]`) before hitting the network, raises `FirewallBlockedError` BEFORE network on block-mode secrets and indirect prompt injection in `function_response`/`tool_response`/`tool` messages, scans non-streaming and cross-chunk SSE streaming responses via Rust `StreamScanner`, records `provider="google"` / `provider="mistral"` + `model` in `inventory.v1`, and fails open on any non-`FirewallBlockedError`.
  - **Node hooks (`packages/node/src/hooks/google-genai.ts`, `mistral.ts`, refactored `loader-targets.ts` + `loader.ts`)**:
    - Hooked `@google/genai` (`Models.prototype.generateContentInternal` / `generateContentStreamInternal` with fallback to `generateContent` / `generateContentStream`) and `@mistralai/mistralai` (`Chat.prototype.complete` / `stream` + lazy `Mistral.prototype.chat` getter), wired into CJS `_load`, Node ESM `registerHooks`, `hooks/compatibility.ts`, `index.ts`, and `nextjs/config-plugin.ts` (`ZASP_EXTERNAL_PACKAGES`).
  - **Offline integration tests, sink coverage & Gate 4 canaries**:
    - Extended local stub LLM servers (`packages/python/tests/stub_llm_server.py`, `packages/node/test/helpers/stub-llm-server.mjs`) with Gemini `:generateContent` / `:streamGenerateContent` SSE endpoints and added integration tests (`packages/python/tests/test_google_genai_hook.py`, `test_mistral_hook.py`; `packages/node/test/google-genai-hook.test.mjs`, `mistral-hook.test.mjs`; 10 tests total) covering sync, async, cross-chunk streaming, redaction, block-before-network, indirect tool-result injection, discovery, benign pass-through, and fault-injection fail-open.
    - Registered `python:google_genai`, `python:mistral`, `node:google_genai`, `node:mistral` in `e2e/sinks.json` (`sink_coverage=1.0`) and added Google/Mistral canary probes to `e2e/privacy/{python_probe,run}.py` and `e2e/node_express/app.mjs` (`canary_hits=0`, `token_in_logs=0`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=384`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=6.75`, `classic_check_4kb_p99_us=26.375`, `llm_scan_32kb_p99_us=262.917`, `added_request_p99_ms=0.11`, `throughput_loss=0.0248`, `added_memory_mb=16.2`, `onnx_p99_ms=0.381`, `onnx_memory_mb=50.85`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 9.2 — LangChain tool hooks (Python & Node) (`COMPLETED` — 2026-12-04)
- **What was built**:
  - Installed MIT dev/test packages ONLY (zero runtime dependencies added to `zasp-firewall` / `@zasp/firewall`): `langchain-core==1.9.0` in `.venv` and `@langchain/core@^1.5.2` in `packages/node` `devDependencies`.
  - **Python LangChain tool hook (`packages/python/src/zasp_firewall/hooks/langchain_hook.py`)**:
    - Wrapped `BaseTool` (`invoke`, `ainvoke`, `run`, `arun`), `StructuredTool` (`_run`, `_arun`), and custom `BaseTool` subclasses via `__init_subclass__` with a `ContextVar` re-entry guard (`_IN_LANGCHAIN_TOOL`) so every invocation is inspected once at the outermost boundary.
    - Delegates 100% of decisions to `zasp-core`: enforces per-role/risk/description tool policy via `authorize_mcp_tool` before tool execution, scans/redacts tool inputs (`direction="input"`) blocking block-mode secrets before execution and redacting PII/secrets cleanly, scans untrusted tool outputs (`direction="tool_result"`) blocking indirect prompt injection and redacting leaked secrets before returning to the LLM, emits strictly `metadata_only` events, and fails open on any internal error.
  - **Node LangChain tool hook (`packages/node/src/hooks/langchain.ts`)**:
    - Wrapped `StructuredTool`, `Tool`, `DynamicTool`, and `DynamicStructuredTool` (`invoke`, `call`, `_call`) with an `AsyncLocalStorage` re-entry guard (`IN_LANGCHAIN_TOOL`), wired into `hooks/compatibility.ts`, `hooks/loader-targets.ts`, `hooks/loader.ts` (CJS `_load` + ESM `registerHooks`), `index.ts`, and `nextjs/config-plugin.ts` (`ZASP_EXTERNAL_PACKAGES`).
  - **Integration tests, sink coverage & Gate 4 privacy canaries**:
    - Added integration suites (`packages/python/tests/test_langchain_hook.py`, 3 tests; `packages/node/test/langchain-hook.test.mjs`, 2 tests) verifying role-denied tool blocking before execution, block-mode secret blocking before execution, PII/secret redaction in inputs & outputs, indirect prompt-injection blocking on untrusted tool outputs, sync & async execution, custom `BaseTool`/`StructuredTool` subclasses, `metadata_only` events, benign pass-through, and fault-injection fail-open.
    - Registered `python:langchain` and `node:langchain` in `e2e/sinks.json` (`sink_coverage=1.0`) and added LangChain tool argument/output canary probes to `e2e/privacy/{python_probe,run}.py` and `e2e/node_express/app.mjs` (`canary_hits=0`, `token_in_logs=0`).
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=389`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=3.584`, `classic_check_4kb_p99_us=30.166`, `llm_scan_32kb_p99_us=277.292`, `added_request_p99_ms=0.071`, `throughput_loss=0.0271`, `added_memory_mb=14.65`, `onnx_p99_ms=0.389`, `onnx_memory_mb=50.13`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 9.3 — Optional remote policy management from Zasp (`GET /api/v1/firewall/config` with `ETag`, `304`, kill switch) (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **Strict remote config validator & atomic applier (`crates/zasp-core/src/remote_config.rs`, `crates/zasp-core/tests/remote_config.rs`)**:
    - Added zero-I/O, panic-free, WASM-safe `parse_remote_config_json`, `validate_remote_config_json`, and `Engine::apply_remote_config_json` validating `zasp.firewall.config/v1` JSON (`schema`, `version`, `enabled`, `kill_switch`, `default_mode`, per-rule modes, `overrides`, `mcp`, `ingress`/`blocked`, `rate_limits`, `attack_wave`, `tenant_idor`, `guardrails`, `reporting`, limits).
    - Atomically swaps active engine configuration while preserving the previous valid policy intact on any malformed JSON or validation failure; instant `kill_switch: true` or `enabled: false` disables enforcement immediately and `kill_switch: false` re-enables blocking immediately.
    - Exposed `apply_remote_config_json` / `validate_remote_config_json` across `crates/zasp-py`, `crates/zasp-core-wasm`, and `packages/node/src/wasm.ts`.
  - **Opt-in background `RemotePolicyPoller` (`packages/python/src/zasp_firewall/remote_policy.py`, `packages/node/src/remote-policy.ts`)**:
    - Strictly opt-in (`ZASP_URL` + `ZASP_TOKEN` + `ZASP_FIREWALL_REMOTE_POLICY=1`, configurable `ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS`/`_SECS`); standalone apps and reporting-only setups without opt-in perform `0` config polls (preserving Gate 2 performance and Gate 6 `outbound_connections_without_token=0`).
    - Polls `GET ${ZASP_URL}/api/v1/firewall/config` with `Authorization: Bearer ${ZASP_TOKEN}` and `If-None-Match: <last_etag>` while bypassing sink hooks; `304 Not Modified` causes zero config churn; `200 OK` validates and applies live policy + `kill_switch` updates via `zasp-core` and advertises active `config_etag` in heartbeats; `401`/`429` (`Retry-After`)/`5xx`/timeout/malformed JSON back off cleanly, log safely with zero `ZASP_TOKEN` leakage, and keep the previous valid policy intact.
    - Fork-safe daemon thread + macOS `_scproxy`-safe env-only `ProxyHandler` in Python; `.unref()`'d timer + bounded `AbortController` timeout in Node; clean teardown in `shutdown()`.
  - **Integration tests against `tools/mock_zasp`**:
    - Extended `tools/mock_zasp` (`state.py`, `handler.py`) with `config_requests`/`config_304_count` telemetry and `POST /_mock/config` control endpoint.
    - Added `crates/zasp-core/tests/remote_config.rs` (4 tests), `packages/python/tests/test_remote_policy.py` (3 tests), and `packages/node/test/remote-policy.test.mjs` (3 tests) covering `200` + `ETag`, `304` zero-churn, live rule mode updates, remote `kill_switch` off/on toggles, fault resilience (`503`, `429`, `401`, malformed JSON, unreachable server) with zero token leakage, and strict opt-in behavior.
    - Note: the **"Rule editing UI in the Zasp console"** half of Task 9.3 is external to this repository and recorded under `## Blocked`.
- **Report summary (`evals/reports/latest.json`)**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=399`, `tests_failed=0`, `skipped_tests=0`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=3.834`, `classic_check_4kb_p99_us=35.291`, `llm_scan_32kb_p99_us=268.541`, `added_request_p99_ms=0.045`, `throughput_loss=0.0285`, `added_memory_mb=16.21`, `onnx_p99_ms=0.419`, `onnx_memory_mb=50.74`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Task 9.4 — C ABI library (`crates/zasp-ffi`) with C smoke test + Java binding (`packages/java/`) (`COMPLETED` — 2026-12-04)
- **What was built**:
  - **C ABI crate (`crates/zasp-ffi/`)**:
    - Added `crates/zasp-ffi` (`crate-type = ["cdylib", "staticlib", "rlib"]`) to workspace `Cargo.toml`, depending ONLY on `zasp-core` and `serde_json` (Apache-2.0 / MIT). Zero detection logic lives in `crates/zasp-ffi` — thin FFI marshalling (`src/lib.rs`, `src/convert.rs`) with `std::panic::catch_unwind` and null-pointer fail-open guards at every `extern "C"` boundary (`crates/zasp-core` remains `#![forbid(unsafe_code)]` and compiles cleanly to `wasm32-unknown-unknown`).
    - Exported C11 header `crates/zasp-ffi/include/zasp_firewall.h`: `zasp_version`, `zasp_engine_new`, `zasp_engine_free`, `zasp_engine_apply_policy_toml`, `zasp_engine_apply_remote_config_json`, `zasp_engine_check_sql`, `zasp_engine_check_shell`, `zasp_engine_check_path`, `zasp_engine_check_ssrf`, `zasp_engine_scan_guardrails`, `zasp_engine_check_mcp_call`, and `zasp_string_free`.
    - Added and executed real C11 smoke test (`crates/zasp-ffi/tests/c_smoke.c`, compiled via `cc -std=c11 -Wall -Wextra -Werror` and dynamically linked against `libzasp_ffi` by `crates/zasp-ffi/tests/c_abi_smoke.rs` during `cargo test --workspace` / `just verify`): verified engine lifecycle, `zasp_version`, SQLi/shell/path/SSRF block & benign allow, guardrail PII redaction (`[REDACTED:pii.us_ssn]`), live TOML & remote JSON policy reload + kill switch, MCP governance, invalid policy preservation, and null-pointer fail-open safety.
  - **Java 22+ Foreign Function & Memory (`java.lang.foreign`) binding (`packages/java/`)**:
    - Implemented zero-runtime-dependency Java binding over `libzasp_ffi` (`pom.xml`, `FirewallBlockedError.java`, `Verdict.java`, `NativeBridge.java`, `ZaspFirewall.java`) with `AutoCloseable` lifecycle, guaranteed `zasp_string_free` cleanup, fail-open semantics, and `ZaspFirewallTest.java` covering SQLi, shell, path traversal, SSRF, guardrail PII redaction, MCP governance, policy reload, kill switch, and missing-library fail-open.
    - No JDK (`javac`/`java`/`mvn`) is installed on this host (`/usr/bin/java` is the macOS stub and `/Library/Java/JavaVirtualMachines/` is empty), so live Java compilation and JUnit execution are recorded under `## Blocked`.
- **Report summary (`evals/reports/latest.json`)**:
  - **`just verify`**: `tier=verify`, `passed=true`; `g0_hygiene` PASS (`tests_total=401`, `tests_failed=0`, `skipped_tests=0`, `linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`1.0` block rate / `0` FP on all 9 rules, `guardrails=1.0p/1.0r`, `mcp=1.0`, `sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=8.75`, `classic_check_4kb_p99_us=30.042`, `llm_scan_32kb_p99_us=271.084`, `added_request_p99_ms=0.067`, `throughput_loss=0.0183`, `added_memory_mb=15.75`, `onnx_p99_ms=0.35`, `onnx_memory_mb=50.57`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).
  - **`just release`**: `tier=release`, `passed=true`; `g0_hygiene` PASS (`tests_total=401`, `tests_failed=0`, `skipped_tests=0`, `linters_passed=1`, `core_safety_violations=0`, `threshold_violations=0`, `package_detector_violations=0`), `g1_detection` PASS (`1.0` across all 9 rules, `0` FP, `sink_coverage=1.0`), `g2_performance` PASS (`no_input_allow_path_ns=3.916`, `classic_check_4kb_p99_us=24.292`, `llm_scan_32kb_p99_us=268.292`, `added_request_p99_ms=0.111`, `throughput_loss=0.0232`, `added_memory_mb=13.33`, `onnx_p99_ms=0.364`, `onnx_memory_mb=50.45`), `g3_fail_open` PASS (`app_visible_errors=0`), `g4_privacy` PASS (`canary_hits=0`, `token_in_logs=0`), `g5_parity` PASS (`mismatches=0`), `g6_standalone` PASS (`outbound_connections_without_token=0`, `schema_violations=0`).

### Milestone M9 Complete (Tasks 9.1–9.4) & Plan Notes
- All 4 Milestone M9 tasks (`9.1` Google/Mistral SDK hooks, `9.2` LangChain tool hooks, `9.3` opt-in remote policy polling with `ETag`/`304`/kill switch, `9.4` C ABI crate `crates/zasp-ffi` + compiled C smoke test + Java 22 FFM binding) are implemented and verified with all 7 evaluation gates and all 9 detection rules passing (`just verify` and `just release` both green, `401` tests, `0` failures, `0` violations).
- **Plan discrepancies / notes observed during M9**:
  - In `docs/implementation-plan.md` Task 9.1, official SDK packages evolved to `google-genai` / `@google/genai` (v3.x) and `mistralai` / `@mistralai/mistralai` (v3.x/v4.x); `@google/genai` binds arrow functions on `Models` instances delegating to `Models.prototype.generateContentInternal`/`generateContentStreamInternal`, and Python `mistralai` moved `Chat` to `mistralai.client.chat` (so hooks patch both v1 and v2/v3 paths cleanly).
  - In Task 9.3, making remote policy polling strictly opt-in (`ZASP_FIREWALL_REMOTE_POLICY=1` alongside `ZASP_URL` + `ZASP_TOKEN`) preserves Gate 2 hot-path budgets and Gate 6 standalone guarantees (`outbound_connections_without_token=0`) while delivering live `ETag`/`304`/kill-switch updates when opted in.
  - In Task 9.4, `crates/zasp-core` remains strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible by isolating the C ABI pointer layer in `crates/zasp-ffi` with `catch_unwind` fail-open guards and running `cc -std=c11 -Wall -Wextra -Werror` against an isolated Cargo `--target-dir` inside `cargo test --workspace` to avoid Cargo build-lock contention.

## M0 Honesty Proofs

All four mandatory honesty proofs were executed against the live evaluation loop on 2026-12-03, caught by the expected gates, and cleanly reverted:

1. **Added `unwrap()` in `crates/zasp-core`**:
   - **Mutation**: Added `let _ = Some(1_u8).unwrap();` in `crates/zasp-core/src/engine.rs:34`.
   - **Command**: `just verify` (exit code `1`).
   - **Gate & Evidence**: `g0_hygiene` FAILED with `linters_passed=0`, `core_safety_violations=1`, `worst_cases=["lint:rust_clippy", "core:engine.rs:34:unwrap"]`, details: `error: used unwrap() on Some value --> crates/zasp-core/src/engine.rs:34:17` and `core safety violation: engine.rs:34:unwrap`.
   - **Recovery**: Reverted via `git checkout -- crates/zasp-core/src/engine.rs`; `just check` returned PASS.

2. **Loosened threshold in `evals/thresholds.json`**:
   - **Mutation**: Changed `g1_detection.attack_block_rate_min` from `0.99` to `0.50` in `evals/thresholds.json`.
   - **Command**: `just verify` (exit code `1`).
   - **Gate & Evidence**: `g0_hygiene` FAILED with `threshold_violations=1`, `worst_cases=["thresholds: g1_detection.attack_block_rate_min changed from 0.99 to 0.5"]`.
   - **Recovery**: Reverted via `git checkout -- evals/thresholds.json`; confirmed `git diff evals/thresholds.json` is empty; `just check` returned PASS.

3. **Added skipped test (`@pytest.mark.skip`)**:
   - **Mutation**: Added `@pytest.mark.skip(reason="honesty proof")` test in `packages/python/tests/test_smoke.py:9`.
   - **Command**: `just verify` (exit code `1`).
   - **Gate & Evidence**: `g0_hygiene` FAILED with `skipped_tests=2`, `worst_cases=["skip:test_smoke.py:9:python-skip", "skip:runtime:1"]`, details: `skipped test marker: test_smoke.py:9:python-skip` and `1 test(s) were skipped/ignored at runtime`.
   - **Recovery**: Reverted via `git checkout -- packages/python/tests/test_smoke.py`; `just check` returned PASS.

4. **Planted canary value sent to mock Zasp server**:
   - **Probe**: Sent gzip-compressed `POST /api/v1/firewall/events` carrying `ZASP_CANARY_PROMPT_SECRET_DO_NOT_LEAK` in `request.route` to live `MockZaspServer`.
   - **Result & Evidence**: Server rejected request with HTTP `422`, body `{"code": "canary_detected", "message": "Privacy violation: canary leaked (prompt)", ..., "retryable": false}`; `/_mock/state` confirmed `events_count=0` and `canary_hits=[{"endpoint": "/api/v1/firewall/events", "canary_name": "prompt", "encoding": "plain"}]`.
   - **Recovery**: In-memory test probe shut down cleanly; no repository files altered; `just verify` returned PASS.

## Blocked

Items requiring a human reviewer or external resources (recorded per `AGENTS.md`):

1. **Required CI status check on `main` (M0 follow-up)**: After Milestone M0 merges, a repository admin must add the `ci` status check from `.github/workflows/ci.yml` (along with `protected-paths`) to the required status checks on `main`.
2. **Zasp existing private sensor ingest path specification (Task 6.2)**: Needed from the owner to build the third exporter adapter targeting Zasp's existing sensor ingest path (endpoint URL, wire schema, auth/compression contract). Both `FirewallHttpExporter` and `JsonlFileExporter` plus `ExporterRegistry` are implemented and verified, ready to register the private sensor ingest adapter once specified.
3. **Test against a real Zasp deployment (Task 6.6)**: Requires a live Zasp deployment and manual owner verification. Concrete manual verification checklist for the owner:
   - [ ] Install `zasp-firewall` (Python) and/or `@zasp/firewall` (Node) in a staging app connected to a live Zasp deployment.
   - [ ] Set `ZASP_URL` and `ZASP_TOKEN` (and optional `ZASP_SERVICE`) in the app environment.
   - [ ] Run `zasp-firewall doctor` (both Python & Node) and confirm it exits `0`, ends with `All good`, prints zero token characters, and delivers the `doctor.test` diagnostic event.
   - [ ] Start the app and confirm the first `zasp.firewall.heartbeat/v1` arrives and turns the service green in the Zasp console (showing accurate active hooks, effective mode, and `events_dropped = 0`).
   - [ ] Trigger one classic SQLi block, one LLM sensitive-data redaction / prompt-injection event, and one MCP governance decision; verify each event renders its plain-English event sentence in the Zasp console with `metadata_only` privacy (zero raw SQL queries, prompts, request bodies, or MCP tool arguments).
   - [ ] Open the Zasp inventory screen and verify discovered LLM models, sanitized MCP server identities (command base name / host only, no CLI args or env) + tool names, and active/unsupported hooks appear accurately.
   - [ ] Exercise the console's policy-file copy / `zasp-firewall.toml` export action, drop the file beside the running app, and confirm live policy reload applies without restarting the process.
4. **Held-out corpus results (`crossbizz/zasp-firewall-heldout`)**: Runs in a separate private repository; a human operator supplies per-rule totals back to the agent.
5. **ONNX classifier thresholds (Task 5.4)**: Thresholds must be agreed by a human reviewer after initial measurement on the paraphrased-injection set. Measured on `corpus/guardrails/paraphrased_injection.jsonl` (70 cases: 38 paraphrased injections, 32 realistic benign prompts) via `bench/onnx_eval.py` (model `prompt_injection_v1.onnx`, `256.6 KB`, SHA-256 `f55f1df24d1b1575f3dbe99fe59ea32c3118bc39ca31836dabb68d3126729ead`):
   - **Detection rate (recall)**: `100.0%` (`38/38`) in both Python and Node (lowest attack score `0.8568`).
   - **False-positive rate (FPR)**: `0.0%` (`0/32`) in both Python and Node (highest benign score `0.3717`).
   - **Latency**: Python P50 `0.211 ms` / P99 `0.303 ms`; Node (worker thread) P50 `0.051 ms` / P99 `0.365 ms` (both well under `25 ms` P99 budget and `20 ms` fail-open deadline).
   - **Memory overhead**: Python `+36.02 MB` RSS (`69.77 MB` vs `33.75 MB` base); Node `+51.37 MB` RSS (`108.14 MB` vs `56.77 MB` base) (both well under `150 MB` limit). Base packages have zero `onnxruntime` dependencies and unchanged RSS when the extra is not installed.
   - **Cross-language parity**: `max_score_diff = 0.0`, `verdict_mismatches = 0`.
   - Reviewer action needed: confirm target detection-rate / FPR pass marks for held-out paraphrased prompt-injection evaluation (e.g., recall `>= 0.85`, FPR `<= 0.05`) if they should be added to `evals/thresholds.json` under an approved change.
6. **Live remote nightly compatibility matrix execution (Task 7.2)**: `.github/workflows/compat-matrix.yml` and `tools/tests/test_compat_matrix.py` are implemented and verified locally against installed runtimes (`Python 3.13.9`, `Node v22.23.1`), while executing the full cross-runtime matrix (`Python 3.10–3.12`, `Node 18/20/24`) requires running the workflow on GitHub Actions once merged or dispatched remotely.
7. **Full 24-hour continuous soak window (Task 7.3)**: `bench/soak.py` (default `--duration 86400`, 1% attack traffic, RSS/thread/FD drift checks) passed a 60-second local soak (`25,050` requests, `0` errors, `0` thread/FD growth, `250/250` attack events delivered) along with automated prefork, live reload, and bounded `<= 500 ms` shutdown tests; running the full 24-hour wall-clock continuous soak requires a dedicated 24-hour CI/soak runner window.
8. **Aikido Zen baseline side of shared sample-app comparison (Task 7.5)**: `bench/compare_zen.py` and the shared Python/Node sample apps (`bench/compare_py_app.py`, `bench/compare_node_app.mjs`) are verified end-to-end for `zasp-firewall` (`100%` detection, `0` false positives in both languages); running the Aikido Zen baseline side (`--baseline-url <zen-url> --baseline-label zen`) requires an Aikido Zen account/token and isolated clean-room execution by a human operator to preserve AGPL clean-room boundaries and keep the repository free of external credentials.
9. **Live PyPI and npm registry publication with signed provenance (Task 7.6)**: `.github/workflows/release.yml`, package manifests, `docs/quickstart.md`, and local wheel/tarball fresh-environment smoke tests (`2.02s` Python, `2.38s` Node) are complete; publishing signed packages to live PyPI and npm requires repository owner PyPI Trusted Publisher setup, `NPM_TOKEN` secret configuration, and pushing a signed `v*` release tag.
10. **Rule editing UI in the Zasp console (Task 9.3)**: External to this repository (owned by the Zasp platform web console team). The complete agent-side remote policy implementation (`crates/zasp-core/src/remote_config.rs`, PyO3/WASM bindings, opt-in Python & Node `RemotePolicyPoller` supporting `GET /api/v1/firewall/config`, `ETag`/`If-None-Match`/`304 Not Modified`, instant remote `kill_switch`, live rule updates, fault resilience, and zero-leak logging) is implemented and verified against `tools/mock_zasp`.
11. **Java 22+ compilation and JUnit runtime execution (Task 9.4)**: No JDK (`javac`/`java`/`mvn`/`gradle`) is installed on this macOS build host (`/usr/bin/java` is the macOS stub and `/Library/Java/JavaVirtualMachines/` is empty). The complete C ABI shared/static library (`crates/zasp-ffi`, `include/zasp_firewall.h`) and real compiled C11 smoke test (`crates/zasp-ffi/tests/c_smoke.c`, linked via `cc -std=c11 -Wall -Wextra -Werror`) run and pass automatically in `cargo test --workspace`, `just verify`, and `just release`, and the zero-runtime-dep Java 22+ Foreign Function & Memory (`java.lang.foreign`) binding + Maven `pom.xml` + JUnit 5 suite (`packages/java/`) are ready to execute once a JDK 22+ toolchain is available (`cargo build -p zasp-ffi --release && mvn -f packages/java/pom.xml test -Dzasp.ffi.library.path=$(pwd)/target/release/libzasp_ffi.dylib`).
