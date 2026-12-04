# Zasp In-App Firewall: Technical Design, Tasks, Tests and Success Criteria

Status: proposal for review. Supersedes PRD v1.2 where the two differ (differences are listed in section 2).
Companion documents: [implementation-plan.md](./implementation-plan.md) (tasks, tests, evaluation loop and end-user experience; it wins where the two differ) and [zasp-platform-api-requirements.md](./zasp-platform-api-requirements.md) (what the Zasp platform has to build).

## 1. Recommendation in brief

Build one detection core in Rust and thin, idiomatic agents per language. The core does no I/O and holds no threads; the language agent owns hooking, request context and network calls.

| Layer | What it owns | Shipped as |
| --- | --- | --- |
| `zasp-core` (Rust) | All detectors, policy evaluation, evidence redaction, event buffer and batch serialization, backoff state | Rust library, `#![forbid(unsafe_code)]` |
| Binding | Type conversion only | Python: PyO3 `abi3` wheel. Node: WebAssembly module. Others: C ABI `cdylib` or the same WebAssembly module |
| Language agent | Hooks, ingress middleware, context propagation, background flush and config poll, fail-open boundary | `zasp-firewall` on PyPI, `@zasp/firewall` on npm |

Why this shape works without hurting the host application:

- **Detection is tied to user input.** A sink argument is analysed only when a value from the current request appears inside it. Most sink calls leave after a substring scan, which costs microseconds, and a query that merely looks suspicious but contains no request data is never blocked.
- **The allow path does not cross into Rust when there is nothing to check.** No request context, or no user input captured, means the wrapper calls the original function immediately.
- **Telemetry is enqueue-only on the request thread.** Serialization, compression and HTTPS happen in the background.
- **A core fault cannot take the process down.** In Node the core runs as WebAssembly, so a Rust panic becomes a catchable JavaScript error. In Python every entry point is wrapped in `catch_unwind` and the core has no `unsafe` code.

## 2. Changes to PRD v1.2

| PRD v1.2 | This design | Reason |
| --- | --- | --- |
| SQLi via `sqlglot` (Python) and `libpg_query` WASM (Node) | One dialect-aware tokenizer in Rust; injection means a user input spans more than one token or changes token structure | `sqlglot` is pure Python and too slow for the hot path; `libpg_query` covers only Postgres. One implementation gives identical verdicts in every language |
| Pattern checks such as `"or 1=1" in query` | Input-correlated detection for SQL, shell, path and SSRF | Pattern-only checks block legitimate queries and miss anything not on the list |
| Latency budget under 2 ms P99 per deterministic check | Under 50 µs P99 per sink check, under 1 ms P99 added per request (section 9) | 2 ms per sink call is not competitive for a request that makes 20 queries |
| Endpoints `https://api.zasp.io/v1/runtime/...`, auth by `ZASP_API_TOKEN` | `ZASP_URL` (deployment address) plus `/api/v1/firewall/...`, auth by a Zasp **sensor token** | Zasp paths are `/api/v1/...` under each deployment's address, and Zasp already issues, rotates and revokes sensor tokens |
| Local JSON allowlist for MCP tools; own PII rule names | Enforce Zasp's existing MCP registry, gateway tool-risk classes and guardrail rule identifiers | One policy in Zasp then drives the hosted gateway, the decision API and the in-app firewall |
| Local ONNX prompt-injection classifier in the MVP | Deterministic rules in the MVP; ONNX as an optional add-on package after MVP | Keeps the default install small and inside the latency budget; a 25 ms synchronous model call blocks the Node event loop unless run in a worker |
| Ring buffer of 1,000 events, flush every 5 s | Same buffer, drop-oldest with a drop counter; attacks flushed within 1 s, statistics every 60 s | An attack should reach Zasp in seconds; aggregate statistics need not |
| Hook `sqlalchemy`, `prisma`, LangChain as separate sinks | Hook drivers and provider SDKs; ORMs and LangChain are covered through them | Fewer hooks, one detection per query. Prisma raw queries are hooked directly |
| Next.js, Bedrock, Prisma in the 8-week MVP | Moved to the release after MVP | Bundled server code bypasses module hooks and needs a bundler plugin; see section 12 |

Two defects in the PRD proof of concept, so they are not carried forward:

- `wrapt.wrap_function_wrapper(sqlite3, "Cursor.execute", ...)` raises `TypeError`, because `sqlite3.Cursor` and `psycopg2` cursors are C extension types whose attributes cannot be replaced. These drivers are hooked at `connect()` by returning a proxied connection and cursor.
- The Python reporter drops the newest event when the queue is full, and the Node reporter does the same. The requirement is drop-oldest.

## 3. Architecture

```
            Customer application process
┌───────────────────────────────────────────────────────────────┐
│ Ingress middleware ── captures route, IP, user, role          │
│        │               keeps a reference to parsed inputs     │
│        ▼                                                      │
│ Application code                                              │
│        │                                                      │
│        ▼                                                      │
│ Sink wrapper (language agent)                                 │
│   1. no context or no inputs?  ──────────────► call original  │
│   2. core.check(inputs, sink, payload)                        │
│        │                                                      │
│        ▼                                                      │
│   ┌─────────────── zasp-core (Rust) ────────────────┐         │
│   │ input match → detector → policy → verdict       │         │
│   │ redact evidence → push event to ring buffer     │         │
│   └─────────────────────────────────────────────────┘         │
│   3. allow │ monitor │ redact │ block (FirewallBlockedError)  │
│                                                               │
│ Background worker (language agent): thread or unref'd timer   │
│   drain events → gzip → POST      poll config with ETag       │
└──────────────────────────────┬────────────────────────────────┘
                               ▼
                         Zasp platform
```

### 3.1 Core interface

The same six operations are exposed through every binding.

| Operation | Purpose |
| --- | --- |
| `engine_new(config)` / `engine_swap_config(config)` | Build or atomically replace the compiled policy |
| `inputs_new()` / `inputs_add(source, path, value)` / `inputs_free()` | Per-request set of user-controlled strings, built lazily on the first sink call |
| `check(inputs, sink_kind, dialect, payload) -> verdict` | SQL, shell, path, outbound host and resolved IP |
| `scan_text(direction, text) -> verdict` | LLM input, LLM output and tool results; may return redacted text |
| `authorize_tool(server_identity, tool, role) -> verdict` | MCP tool call decision |
| `drain_events(max_bytes)` / `heartbeat()` / `report_result(status)` | Sans-I/O reporting: the agent sends the bytes and tells the core what happened |

A verdict is `allow`, `monitor`, `redact` or `block`, with a rule identifier and already-redacted evidence. The core never returns raw payloads.

### 3.2 Bindings per language

| Language | Binding | Hooking | Phase |
| --- | --- | --- | --- |
| Python 3.10+ | PyO3, one `abi3` wheel per platform (manylinux, musllinux, macOS, Windows; x64 and arm64) | `wrapt` post-import hooks; proxy objects for C-extension drivers | MVP |
| Node 18+ | WebAssembly, loaded synchronously at preload | `module.registerHooks()` on 22.15+, `Module._load` patch on 18 to 22.14 | MVP |
| Java 17+ | WebAssembly on a pure-JVM runtime, or JNI if benchmarks require | `-javaagent` with bytecode instrumentation | Later |
| .NET 8+ | P/Invoke to the C ABI library | Startup hook plus runtime patching | Later |
| PHP 8.1+ | Extension linking the core; a local agent process aggregates, since workers are short-lived | Function and method hooks in the extension | Later |
| Go | WebAssembly on a pure-Go runtime, no cgo | Compile-time instrumentation | Later |
| Ruby 3.1+ | Native extension | `Module#prepend` | Later |

Node uses WebAssembly rather than a native addon because one artifact runs on every platform, including Alpine and Lambda, with no install script, and because a trap is catchable. A native addon is added only if the benchmark in section 9 shows WebAssembly missing the budget.

### 3.3 Repository layout

```
crates/zasp-core/         detectors, policy, events (no I/O, no unsafe)
crates/zasp-core-ffi/     C ABI cdylib and generated header
crates/zasp-core-wasm/    wasm32 build
crates/zasp-py/           PyO3 binding
packages/python/          zasp_firewall: hooks, middleware, reporter
packages/node/            @zasp/firewall: register, hooks, middleware, reporter
spec/                     JSON Schemas: event, heartbeat, config bundle
corpus/                   shared attack and benign vectors (JSON)
e2e/                      sample apps, mock Zasp server, attack scripts
bench/                    micro and macro benchmarks
```

`corpus/` is the parity guarantee: the Rust tests, the Python agent and the Node agent all run the same vectors and must return the same verdicts.

## 4. Detection engines

All classic detectors share step one: find which captured inputs (minimum length 3, after URL and JSON decoding variants) occur in the sink payload. No match means allow.

| Rule | Sink | Decision after an input match |
| --- | --- | --- |
| `sql_injection` | Driver `execute`/`query` | Tokenize the query for the driver's dialect. Block when the input is not confined to a single literal or identifier token, or when removing it changes the token sequence |
| `shell_injection` | `subprocess`, `os.system`, `child_process` | Same test with a shell tokenizer, applied only when a shell interprets the string. Argument-vector calls are checked for an input that becomes the executable or an option |
| `path_traversal` | `open`, `os`/`pathlib`, `fs` | Block when the input contains a parent-directory segment or is absolute, and the normalized path leaves the directory it would otherwise resolve to |
| `ssrf` | DNS resolution and socket connect | Block when the destination host came from user input and the resolved address is loopback, private, link-local, unique-local, or a cloud metadata address. Checked at connect time, so redirects and DNS rebinding are covered |
| `ssrf_metadata` (optional) | Same | Block metadata addresses regardless of input, with an allowlist for cloud SDKs |

AI and agent rules do not need an input match; they inspect what crosses the model or tool boundary.

| Rule family | Sink | Decision |
| --- | --- | --- |
| `pii.*`, `secret.*` | Messages sent to OpenAI and Anthropic SDKs (sync, async, streaming, Responses API) | Linear-time regex set with checksum validation (Luhn for cards) and entropy for generic tokens. Mode per rule: block, redact, monitor, off |
| `injection.*` | User turns, retrieved documents and tool results entering a model call | Deterministic phrase and structure rules matching Zasp's four existing identifiers. Tool results are scanned as indirect injection |
| `mcp.server_blocked`, `mcp.server_unapproved` | MCP client `call_tool` / `callTool` | Server identity looked up in the synced Zasp MCP registry |
| `mcp.tool_risk_denied`, `mcp.tool_role_denied` | Same, plus server-side tool handlers | Tool risk class and per-role allow and deny lists from the config bundle |

Rule identifiers for PII, secrets and injection are exactly those of Zasp's guardrail policy (`pii.us_ssn`, `secret.private_key`, `injection.role_switch` and so on), so the Environment's existing policy applies unchanged.

## 5. Instrumentation

### 5.1 Python

- `zasp_firewall.protect()` or `python -m zasp_firewall run -- <cmd>`; both register `wrapt` post-import hooks, so nothing is imported early.
- Middleware is inserted automatically: ASGI wrapper for FastAPI and Starlette, WSGI wrapper for Flask, a middleware entry for Django.
- Context lives in one `ContextVar`. User identity comes from `zasp_firewall.set_user(id, role)` or framework auth where it is standard (Django `request.user`).
- Drivers written in C (`psycopg2`, `sqlite3`) are hooked at `connect()`; pure-Python and Cython drivers (`asyncpg`, `psycopg` 3) are hooked at method level.
- Prefork servers: the background thread and HTTP session are recreated in each child through `os.register_at_fork`.

### 5.2 Node

- `node --import @zasp/firewall/register app.js`, or `require('@zasp/firewall')` first for CommonJS.
- CommonJS packages: patch the exports object after load.
- ESM packages: the `load` hook appends one line that hands the module's own classes to the agent, which patches prototypes. No source rewriting or parser is involved.
- Built-ins (`child_process`, `fs`, `dns`, `net`): patch, then `module.syncBuiltinESMExports()`.
- Context lives in one `AsyncLocalStorage`. Express and Fastify middleware is installed by hooking the framework's app factory.

### 5.3 Fail-open rules

1. Every wrapper catches everything except `FirewallBlockedError` and then calls the original function.
2. A check that exceeds 5 ms is abandoned and counted; the call is allowed.
3. Five internal errors from one hook in a minute disable that hook until restart; the heartbeat reports it.
4. `ZASP_FIREWALL_DISABLED=1` and `enabled: false` in remote config both turn the agent into a no-op.
5. A policy with `failure_mode: closed` in Zasp is honoured only for that policy and only when explicitly set.
6. A missing or incompatible native binary logs once and leaves the application unprotected rather than failing import.

## 6. Reporting and configuration

- **Events**: detections only. Batched, gzip JSON, `POST /api/v1/firewall/events`. Flushed within 1 s of the first queued event, at most 100 events or 256 KB per request. Exponential backoff with jitter; `429` and `Retry-After` respected.
- **Heartbeat**: every 60 s. Instance identity, agent version, hooked packages, per-sink call and detection counts, check latency histogram, dropped events, disabled hooks.
- **Config**: `GET /api/v1/firewall/config` with `If-None-Match`, every 30 s. The bundle is validated and compiled off the request thread, then swapped atomically. An invalid bundle is rejected and the previous one kept.
- **Start-up without Zasp**: built-in defaults in monitor mode. Blocking requires either a fetched config or `ZASP_FIREWALL_MODE=block`.
- **Privacy**: by default an event carries the rule identifier, the sink, the input's source path (for example `body.user.name`), and the size and SHA-256 digest of the whole payload, which is what Zasp's gateway records hold. A masked snippet of at most 128 characters is sent only in `full` mode. A digest is never taken of a matched value alone, since a short value such as an SSN could be recovered from it.
- **Bridge mode**: if the config endpoint returns 404, the agent builds its config from Zasp's existing guardrail policy, runtime policies, gateway policy and MCP registry endpoints.

Schemas are in the companion document and will be checked in under `spec/`.

## 7. Performance design

| Technique | Effect |
| --- | --- |
| Wrapper returns before calling the core when there is no context or no inputs | Background jobs and health checks pay a dictionary lookup |
| Inputs flattened lazily on the first sink call, capped at 512 values, 64 KB total, depth 8 | Requests that never reach a sink pay nothing |
| Substring scan before any tokenizing | Most sink calls end here |
| Compiled policy behind an atomic pointer; counters are atomics | No locks on the request path |
| No allocation on the allow path; verdict returned as an integer | No garbage-collector pressure in the host |
| LLM scan uses one compiled regex set with literal prefilters; linear time | No catastrophic backtracking on hostile input |
| Python: borrowed UTF-8 view of `str`; GIL released for payloads over 64 KB | Other threads keep running during large scans |
| Node: strings encoded into preallocated WebAssembly memory | No per-call buffer allocation |
| Event serialization and compression at flush time | Detection path only writes a small struct |

## 8. Work plan

Eight weeks is achievable for the scope below with about four engineers (two Rust and detection, one Python, one Node), plus the Zasp platform work running in parallel from week 1. Each task is done when its tests in section 9 pass in CI.

**M0. Foundations (week 1)**
- T0.1 Workspace, CI matrix (Linux glibc and musl, macOS, Windows; x64 and arm64), dependency licence check.
- T0.2 `spec/`: event, heartbeat and config bundle schemas agreed with the Zasp team.
- T0.3 Mock Zasp server implementing those three endpoints, with fault injection (latency, 5xx, 429, malformed body).
- T0.4 Corpus format and runner; first 200 vectors per classic rule.
- T0.5 Core skeleton: engine, input set, verdict, ring buffer, config swap.

**M1. Core detectors (weeks 2 to 3)**
- T1.1 Input matcher with decoding variants.
- T1.2 SQL tokenizer for Postgres, MySQL and SQLite; `sql_injection`.
- T1.3 Shell tokenizer; `shell_injection`.
- T1.4 `path_traversal`.
- T1.5 IP classification and `ssrf`.
- T1.6 Fuzz targets for every tokenizer and the matcher.
- T1.7 PyO3 and WebAssembly bindings with the corpus runner in each.

**M2. Agents and classic sinks (weeks 3 to 5)**
- T2.1 Python: `protect()`, context, FastAPI, Flask and Django middleware.
- T2.2 Python sinks: `psycopg2`, `psycopg`, `asyncpg`, `sqlite3`, `subprocess`/`os`, file open, socket and DNS.
- T2.3 Node: register entry, CommonJS and ESM hooks, context, Express and Fastify middleware.
- T2.4 Node sinks: `pg`, `mysql2`, `child_process`, `fs`, `dns`/`net`, `fetch`.
- T2.5 Fail-open boundary, check deadline, hook circuit breaker, kill switch.
- T2.6 Sample vulnerable apps per framework and the attack scripts that drive them.

**M3. AI and MCP (weeks 5 to 6)**
- T3.1 Guardrail rule set in the core (11 Zasp rules), redaction.
- T3.2 OpenAI and Anthropic SDK hooks in both languages, including async and streaming.
- T3.3 MCP client and server hooks in both languages; registry, risk class and role decisions.
- T3.4 Indirect injection: scan tool results and retrieved content.

**M4. Zasp integration (weeks 6 to 7)**
- T4.1 Reporter: drain, gzip, send, backoff; heartbeat.
- T4.2 Config poller and bundle compiler; mapping from Zasp guardrail policy, MCP registry and runtime policies.
- T4.3 End-to-end against a real Zasp deployment once the endpoints exist; the mock server stays as the CI target.

**M5. Hardening and design partners (weeks 7 to 8)**
- T5.1 Performance gates in CI; comparison run against Zen on the same sample apps.
- T5.2 Compatibility matrix: runtime versions crossed with framework and driver versions.
- T5.3 24-hour soak; fork, reload and shutdown behaviour.
- T5.4 Signed release artifacts with provenance; install documentation.
- T5.5 Deploy to 3 to 5 design partners in monitor mode.

**After MVP**: Next.js and bundler plugins, Prisma, Bedrock, Mistral and Google SDKs, NoSQL injection, ONNX classifier package, rate limiting and user blocking, API route discovery, Java agent.

## 9. Test plan

| Level | What runs | Gate |
| --- | --- | --- |
| Unit (Rust) | Each detector against `corpus/`; property tests: a query built only from parameter placeholders never blocks; an input confined to one string literal never blocks | Every commit |
| Fuzz | Tokenizers, matcher, config parser, `scan_text` | Nightly, 0 panics or hangs |
| Parity | Same corpus through the Python and Node bindings | Verdicts identical to Rust |
| Hook integration | Real drivers against Postgres, MySQL and SQLite containers; real SDK clients against a stub model server; real MCP client and server | Each sink blocks its attack vector and passes its benign vector |
| End-to-end | Sample apps with known vulnerabilities, attacked over HTTP; events asserted on the mock Zasp server with correct route, user and rule | Every commit for one app per language; full matrix nightly |
| False positives | Framework and ORM test suites run under the agent in block mode; replay of recorded benign traffic with realistic inputs (names with apostrophes, SQL in a blog body, URLs in JSON) | 0 blocks |
| Fault injection | Panic injected into each detector; Zasp unreachable, slow, returning 5xx, 429 and garbage; invalid config bundle; full buffer; fork after start; unsupported driver version | 0 application-visible errors, 0 added request latency from Zasp faults |
| Performance | Microbenchmarks per check; macrobenchmark of sample apps with and without the agent under load | Thresholds in section 10; a regression over 10% fails the build |
| Compatibility | Python 3.10 to 3.13, Node 18, 20, 22, 24; two latest major versions of each framework and driver | Nightly |
| Soak | 24 hours at steady load with 1% attack traffic | No memory growth after warm-up; no thread or handle growth |
| Security | Evidence never contains the matched secret; token never logged; dependency audit | Every commit |

## 10. What must be true for this to be a success

These are targets to be measured, not results. Each has an automated check from section 9.

**Protection**
1. At least 99% of the attack corpus is blocked for SQL injection, shell injection, path traversal and SSRF across all supported sinks. The corpus includes public payload lists and tool-generated payloads, with encoding and bypass variants.
2. Zero blocks across the false-positive suite.
3. On the shared sample apps, detection rate is at least equal to Zen's, with no more false positives.
4. For PII and secret rules on a labelled set: precision at least 99% and recall at least 95% for rules whose default mode is block or redact.
5. Deterministic injection rules: false-positive rate under 1% on a benign prompt set, with recall published per public dataset rather than promised.
6. MCP decisions match the Zasp registry and gateway policy in 100% of test cases.

**Performance**
7. Allow path with no user input: under 1 µs added per sink call.
8. Classic check with inputs present: P99 under 50 µs for payloads up to 4 KB.
9. LLM payload scan: P99 under 1 ms per 32 KB.
10. Added request latency on the sample apps: P99 under 1 ms; throughput loss under 3%.
11. Resident memory added: under 30 MB.
12. Start-up added: under 50 ms; installed size under 5 MB per platform.
13. Zero network calls on the request path.

**Reliability**
14. Zero application-visible errors in the fault-injection suite.
15. Zero crashes attributable to the agent in the 24-hour soak and during the design-partner period.
16. One-line removal: disabling the agent restores original behaviour with no restart-order requirements.

**Platform**
17. A blocked attack is visible in Zasp within 10 s at P95.
18. A policy change in Zasp takes effect in every running instance within 60 s.
19. Every dropped event is counted and visible in the heartbeat; nothing is lost silently.
20. No raw query, prompt or request body leaves the process in `metadata_only` mode; verified by inspecting every byte sent to the mock server.

**Adoption**
21. Install to first event in Zasp in under 5 minutes, with one environment variable pair and one line of code or one flag.
22. Each design partner runs two weeks in monitor mode with zero confirmed false positives before any rule is enforced.

## 11. Licensing and clean-room rules

- Zen is dual-licensed under AGPL and a commercial licence. No Zen source is copied or translated. Engineers who write detectors work from this document and public standards, not from Zen's code.
- Running Zen as a black box for the comparison in criterion 3 is permitted use; only results are recorded.
- Dependencies are restricted to MIT, Apache-2.0, BSD and similar, enforced in CI.

## 12. Risks

| Risk | Mitigation |
| --- | --- |
| Bundled server code (Next.js, esbuild, webpack) bypasses Node module hooks | Document externalizing the hooked packages for MVP; bundler plugins after MVP |
| Input correlation misses stored and second-order injection | Stated limitation for MVP. Optional strict rules (stacked statements, metadata address) can run without an input match |
| Driver internals change between versions | Version-ranged hook table; an unknown version logs, reports in the heartbeat and leaves the sink unhooked |
| Wheel or WebAssembly unavailable on a platform | Agent stays inert and says so; platform matrix in CI |
| Zasp endpoints not ready by week 6 | Mock server is the contract; the agent ships against `spec/` and can run local-only with a policy file |
| Another agent (APM, OpenTelemetry) patches the same functions | Wrappers preserve signatures and attributes; compatibility tests with common APM agents |
| Sensor tokens expire | Platform requirement P0-1 covers renewal; the agent surfaces days-to-expiry in logs and heartbeat |

## 13. Decisions needed

1. Confirm the endpoint names and the sensor-token model in the companion document with the Zasp team, since they block T0.2.
2. Confirm deferring Next.js, Prisma, Bedrock and ONNX to after MVP.
3. Team size and whether the Zasp platform work can start in week 1.
