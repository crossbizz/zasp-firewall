# Zasp In-App Firewall: Implementation Plan

This is the build plan: the end-user experience, the tasks in order, the test for each task, and the evaluation loop an AI coding agent runs while building. Architecture and detection design are in [design.md](./design.md); the Zasp platform contract is in [zasp-platform-api-requirements.md](./zasp-platform-api-requirements.md). Where this plan and `design.md` differ, this plan wins.

## 1. What changed after reviewing the second plan

| Adopted | Why |
| --- | --- |
| Bridge mode: read policy from Zasp's existing endpoints when the firewall config endpoint returns 404 | The agent enforces real Zasp policy before the platform team ships anything. Policy only; events still need the new ingest endpoint |
| Events carry size and SHA-256 digest of the payload by default, no snippet | This is how Zasp's own gateway and guardrail records work. Snippets become opt-in (`full` mode) |
| Evaluation loop designed for an AI agent: tiered commands, hygiene gate, held-out corpus, locked thresholds, baseline ratchet | The build is being done by an agent, which needs fast, deterministic, hard-to-game feedback |
| Discovery reporting: LLM providers and models, MCP servers (including local stdio ones) and their tools | Zasp is an agent inventory product; the firewall sees what agentless discovery cannot |
| MCP `tools/list` filtering and scanning of tool descriptions | Hides denied tools from the model and catches poisoned descriptions |
| Cross-chunk scanning for streamed model output | A secret split across two chunks must still be caught |
| `set_agent()` mapped to `X-Zasp-Agent-Id`; local policy file for offline use | Correlates with existing Zasp records; lets developers try the firewall with no account |
| Zen parity as explicit milestones: NoSQL injection, prototype pollution, rate limiting, user, IP and bot blocking, attack waves, tenant IDOR | These were listed only as "later"; they are now scheduled and tested |
| Lint rule forbidding `unwrap`, `expect` and `panic!` in the core | Cheap enforcement of the fail-open guarantee |

| Not adopted | Why |
| --- | --- |
| Full SQL parse and tautology rules for injection | A parser rejects valid vendor-specific SQL, and tautology lists both miss attacks and flag legitimate queries. The token-boundary test stays. A parser is used only for tenant IDOR, where it is needed |
| HTTP exporter and policy poller inside the Rust core | Puts a TLS stack and threads in the core, which breaks the WebAssembly build and fork safety in Python. The core stays free of I/O |
| Native Node addon first, WebAssembly as fallback | Two artifacts that must behave identically. WebAssembly first; native only if the benchmark requires it |
| ONNX classifier, Next.js, Bedrock, LangChain and a C ABI in the first release | Each is scheduled (M8) but none blocks a usable product |
| Building the whole core before any language agent | An agent builds better against a working vertical slice. M1 is one rule working end to end in both languages |
| Framework references computed in the agent | Zasp maps rules to frameworks server-side, so mappings change without an agent release |
| Held-out corpus hidden by an ignore file | An agent with a shell can read it. The held-out corpus lives outside the repository and is run only by CI |
| Automatic blocking of an IP on attack-wave detection | Shared addresses make this risky. Ships as monitor, with blocking opt-in |

## 2. End-user experience

The rule for every surface: one obvious way to do each thing, the same names in every language, and safe defaults.

### 2.1 Install and first event

```bash
pip install zasp-firewall
```

```bash
export ZASP_URL=https://zasp.example.com
```

```bash
export ZASP_TOKEN=zasp_sensor_v1.…
```

```python
import zasp_firewall
zasp_firewall.protect()
```

Node is the same three steps:

```bash
npm install @zasp/firewall
```

```bash
node --import @zasp/firewall/register app.js
```

No code change is needed for Node. For Python without a code change: `zasp-firewall run -- gunicorn app:app`.

With no `ZASP_TOKEN`, the firewall still runs, in monitor mode, logging detections locally. This is the try-it-out path.

### 2.2 Configuration

Five environment variables, the same in every language. Everything else is managed in Zasp.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ZASP_URL` | none | Zasp deployment address |
| `ZASP_TOKEN` | none | Sensor token |
| `ZASP_FIREWALL_MODE` | `monitor` | `monitor`, `block` or `off`. Zasp policy overrides it once fetched |
| `ZASP_SERVICE` | package or folder name | Service name shown in Zasp |
| `ZASP_FIREWALL_POLICY_FILE` | none | Local policy file, for offline use and tests |

### 2.3 Public API

Six names. Python uses snake case, Node camel case; nothing else differs.

| Function | Purpose |
| --- | --- |
| `protect()` | Start the firewall. Safe to call twice |
| `set_user(id, role=None)` | Attach the authenticated user to the current request |
| `set_agent(id)` | Attach the AI agent identity, as Zasp knows it |
| `set_tenant(id)` | Attach the tenant, for tenant IDOR checks (M7) |
| `on_block(handler)` | Customize the response to a blocked request |
| `FirewallBlockedError` | Raised at a blocked sink. Fields: `rule_id`, `request_id` |

### 2.4 What the developer sees

One line at start-up:

```
zasp-firewall 0.1.0 active · mode=monitor · hooks: fastapi, psycopg2, openai, mcp · zasp: connected
```

One line per detection:

```
zasp-firewall BLOCKED sql_injection · POST /orders/search · input body.filters.name · app/orders.py:88 · req_98234
```

A blocked HTTP request returns `403` with `{"error": "request_blocked", "request_id": "req_98234"}`. The rule is not revealed to the caller. A blocked MCP tool call returns a normal MCP tool error, so the model can continue.

`zasp-firewall doctor` (both languages) checks the token and connectivity, lists what is hooked and what was found but is unsupported, and sends a test event that appears in Zasp. Its output ends with either "All good" or the one thing to fix.

### 2.5 Zasp console

| Screen | What the user does there |
| --- | --- |
| Set-up wizard | Pick a language, copy the two variables and one line, watch "waiting for first heartbeat" turn green, press "send test event" |
| Protection overview | See services protected, detections over time, and any instance that is unhealthy |
| Events | Filter by rule, service, route, user. Each event reads as a sentence: "A value from `body.filters.name` changed the structure of a SQL query at `app/orders.py:88`" |
| Event detail actions | Enforce this rule, add an exception for this route, block this user |
| Rules | One table. Each rule has a single mode control (Off, Monitor, Block, and Redact where it applies) and shows "would have blocked N requests in the last 7 days" before it is enforced |
| Instances | Version, hooks active, last heartbeat, dropped events |
| Kill switch | One control per Environment that turns every instance into a no-op within 60 s |

## 3. Evaluation loop for the building agent

### 3.1 Commands

| Command | Time | When | What runs |
| --- | --- | --- | --- |
| `just check` | under 20 s | After every edit | Gate 0, unit tests for changed crates and packages, changed corpus files |
| `just verify` | under 2 min | Before a task is marked done | Gates 0 to 6 on the development corpus, written to `evals/reports/latest.json` |
| `just release` | under 15 min | CI on every pull request | Everything in `verify`, plus held-out corpus, load benchmarks, soak, fuzz, compatibility matrix, baseline comparison |

`evals/reports/latest.json` lists each gate with pass or fail, each metric against its threshold, and the five worst failing case identifiers. The agent reads this file instead of raw logs.

### 3.2 Gates

| Gate | Passes when |
| --- | --- |
| 0. Hygiene | Formatters and linters clean; no `unwrap`, `expect`, `panic!` or `unsafe` in `zasp-core`; no skipped tests; test count not below baseline; `thresholds.json` unchanged from the main branch; no detector logic in `packages/` |
| 1. Detection | Attack corpus blocked at 99% or better per classic rule; false-positive suite at zero blocks; guardrail rules at 99% precision and 95% recall; MCP cases at 100% |
| 2. Performance | No-input allow path under 1 µs; classic check P99 under 50 µs at 4 KB; LLM scan P99 under 1 ms per 32 KB; sample apps lose under 3% throughput and add under 1 ms P99; added memory under 30 MB; no metric more than 10% worse than baseline |
| 3. Fail-open | Zero application-visible errors with panics injected into every detector, Zasp down, slow, or returning 5xx, 429 or garbage, invalid config, full buffer, fork after start |
| 4. Privacy | Canary values (SSN, card number, API key, SQL literal, prompt text) placed in attack traffic never appear in any byte sent to the mock Zasp server; the token never appears in logs |
| 5. Parity | Rust, Python and Node return identical verdict, rule and redacted text for every corpus case |
| 6. Zasp contract | Agent passes end-to-end tests against the mock server in both config modes (firewall endpoint, and bridge mode on existing endpoints); schemas in `spec/` validate; policy change applied within 60 s |

### 3.3 Rules that keep the loop honest

- **Test first.** A task starts by adding corpus cases or tests that fail, then the code.
- **Thresholds are locked.** `evals/thresholds.json` is owned by a human reviewer. CI compares it to the main branch and fails on any loosening.
- **Held-out corpus is outside the repository.** CI fetches it with a secret, and reports only per-rule totals. Case contents never reach the agent.
- **Baseline ratchet.** `evals/baseline.json` records test count and performance. It is updated only by CI on merge.
- **No model as judge.** Every gate is deterministic code. New adversarial cases are generated offline, reviewed by a person, and added to the held-out corpus.
- **Corpus cases need a source.** Each case records where it came from (public payload list, tool output, real-world report), so the agent cannot pass by writing cases to fit the code.
- **Agent instructions** live in `AGENTS.md` at the repository root: the loop above, the task list in this document, and the rule that a task is done only when `just verify` is green and `progress.md` is updated.

## 4. Tasks

Each task lists what is built and the test that proves it. A milestone is complete when `just verify` passes with that milestone's gates switched on in `thresholds.json`.

### M0. Loop and contracts

| Task | Build | Done when |
| --- | --- | --- |
| 0.1 | Workspace: Cargo, Python (maturin), Node (TypeScript); `justfile`; CI on Linux glibc and musl, macOS, Windows, x64 and arm64 | `just check` runs and passes on an empty workspace in CI |
| 0.2 | `evals/runner`, `thresholds.json`, `baseline.json`, Gate 0 checks, `AGENTS.md`, `progress.md` | A deliberately added `unwrap` in the core and a loosened threshold each fail CI |
| 0.3 | `spec/`: JSON Schemas for events, heartbeat, inventory, config | Schemas validate; example documents in the requirements doc pass them |
| 0.4 | Mock Zasp server: firewall endpoints, the five existing read endpoints, fault injection, canary scanner | Its own tests cover 200, 304, 401, 429, 5xx, slow response, and rejection of a payload containing a canary |
| 0.5 | Corpus format and runner; 50 seed cases per classic rule with sources | Runner reports 0% detection against a stub engine |

### M1. One rule, end to end, both languages

| Task | Build | Done when |
| --- | --- | --- |
| 1.1 | Core: engine, input set, verdict, config swap, event buffer (drop-oldest, counted) | Unit tests; buffer test proves oldest is dropped and counted |
| 1.2 | Core: input matcher; SQL tokenizer for Postgres, MySQL, SQLite; `sql_injection` | Corpus at threshold; property tests: a query of placeholders never blocks, an input inside one string literal never blocks |
| 1.3 | Python binding and WebAssembly binding with corpus runners | Gate 5 green for SQL cases |
| 1.4 | Python agent: `protect()`, context, FastAPI middleware, `psycopg2` and `sqlite3` hooks, fail-open wrapper | Sample app: attack returns 403, benign request returns 200, injected panic returns 200 |
| 1.5 | Node agent: register entry, CommonJS and ESM hooks, context, Express middleware, `pg` hook | Same three assertions, under both `--import` and `require` |
| 1.6 | Reporter in both agents: drain, gzip, send, backoff | Event arrives at mock server with correct route, user and rule; Gate 4 green; request latency unchanged when the mock server hangs |

### M2. Classic rules and sinks

| Task | Build | Done when |
| --- | --- | --- |
| 2.1 | `shell_injection` with shell tokenizer | Corpus at threshold; argument-vector calls without a shell do not block on metacharacters |
| 2.2 | `path_traversal` | Corpus at threshold, including encoded and Windows forms |
| 2.3 | `ssrf` with IP classification, checked at connect | Corpus at threshold, including redirect to a private address, DNS rebinding, IPv4-mapped IPv6 |
| 2.4 | Python sinks: `psycopg`, `asyncpg`, `pymysql`, `subprocess` and `os`, file open, socket and DNS; Flask and Django middleware | Each sink has one blocking and one benign integration test against a real driver or container |
| 2.5 | Node sinks: `mysql2`, `better-sqlite3`, `child_process`, `fs`, `dns` and `net`, `fetch`; Fastify middleware | Same |
| 2.6 | Check deadline, per-hook circuit breaker, kill switch, version-ranged hook table | Gate 3 green; an unsupported driver version leaves the sink unhooked and is reported |
| 2.7 | False-positive suite: framework and ORM test suites under block mode; benign traffic replay | Zero blocks |
| 2.8 | Fuzz targets for tokenizers, matcher, config parser | Ten minutes per target with no panic or hang |

### M3. AI guardrails

| Task | Build | Done when |
| --- | --- | --- |
| 3.1 | Core: the 11 Zasp guardrail rules, modes, redaction as `[REDACTED:<rule id>]` | Corpus at threshold; card numbers failing the checksum are untouched |
| 3.2 | Core: streaming scanner that holds back enough trailing bytes to match across chunks | A secret split at every possible chunk boundary is caught; output is byte-identical to the non-streamed result |
| 3.3 | OpenAI and Anthropic hooks, Python and Node: sync, async, streaming, Responses API | Stub model server receives redacted text; block raises before any network call |
| 3.4 | Scan of tool results and retrieved content entering a model call | Indirect injection case blocked; benign tool result passes |
| 3.5 | Discovery: record provider and model per call | Appears in the inventory payload at the mock server |

### M4. MCP governance

| Task | Build | Done when |
| --- | --- | --- |
| 4.1 | Core: registry status, unapproved-server setting, tool risk class, per-role allow and deny | Corpus at 100% |
| 4.2 | MCP client hooks, Python and Node, stdio and HTTP transports: `call_tool` decision | Blocked call returns an MCP tool error; allowed call unchanged |
| 4.3 | `tools/list` filtering; guardrail scan of tool descriptions | Denied and poisoned tools are absent from the list the model receives |
| 4.4 | MCP server-side handler hook | A server built with the SDK enforces role denial |
| 4.5 | Discovery: servers (stdio command base name, or host) and tool names | Appears in inventory; no arguments or environment values are sent |

### M5. Zasp integration and developer experience

| Task | Build | Done when |
| --- | --- | --- |
| 5.1 | Config poller with `ETag`; compile and atomic swap; reject invalid config | Mode change at the mock server takes effect in a running app without restart |
| 5.2 | Bridge mode: on 404, build config from the existing guardrail, policy, gateway and MCP registry endpoints | Gate 6 green in bridge mode |
| 5.3 | Heartbeat and inventory payloads | Schema-valid at the mock server; dropped events and disabled hooks reported |
| 5.4 | Local policy file; no-token local mode | App with no token logs a detection and makes no network call |
| 5.5 | Start-up line, detection line, default 403 body, `on_block`, `set_user`, `set_agent` | Snapshot tests of each output |
| 5.6 | `zasp-firewall doctor` in both languages | Reports each failure mode with one fix; test event reaches the mock server |
| 5.7 | Test against a real Zasp deployment | Checklist run by a person once the endpoints exist |

### M6. Hardening and release

| Task | Build | Done when |
| --- | --- | --- |
| 6.1 | Micro and load benchmarks wired to Gate 2 | Thresholds met; regression over 10% fails CI |
| 6.2 | Compatibility matrix: Python 3.10 to 3.13, Node 18 to 24, two latest majors of each framework and driver | Nightly job green |
| 6.3 | Soak: 24 hours with 1% attack traffic; prefork, reload and shutdown tests | No memory, thread or handle growth; shutdown flush bounded at 500 ms |
| 6.4 | Coexistence with common APM agents | Sample apps pass with each agent loaded |
| 6.5 | Comparison run against Zen on the shared sample apps | Results recorded; detection at least equal |
| 6.6 | Wheels and npm package with signed provenance; quickstart documentation | Fresh machine reaches first event in under 5 minutes by following the quickstart |

### M7. Zen parity

| Task | Build | Done when |
| --- | --- | --- |
| 7.1 | NoSQL injection; `pymongo`, `motor`, `mongodb` hooks | Corpus at threshold |
| 7.2 | Prototype pollution guard at Node ingress | Corpus at threshold |
| 7.3 | Blocked users, IP ranges and bot lists from config, enforced at ingress | Integration tests; lists applied within 60 s |
| 7.4 | Rate limiting per route, by user or IP | Limit enforced within 5% under concurrent load |
| 7.5 | Attack-wave detection, monitor by default | One correlated event per wave |
| 7.6 | Tenant IDOR: SQL parser, `set_tenant`, protected-table config, monitor first | Corpus at threshold across joins, subqueries, inserts; unparseable SQL is allowed and counted |
| 7.7 | Route inventory from observed requests | Routes and methods appear in inventory |

### M8. Breadth

Next.js and bundler plugins; Prisma; Bedrock, Google and Mistral SDKs; LangChain tool hooks; optional ONNX classifier package; C ABI library with a smoke test and the first additional language (Java).

## 5. Tests by level

| Level | Location | Covers |
| --- | --- | --- |
| Unit and property | `crates/*/tests` | Detectors, tokenizers, policy, buffer |
| Corpus | `corpus/` | Shared attack and benign cases, run by Rust, Python and Node |
| Hook integration | `packages/*/tests` | Each sink against a real driver, SDK or MCP peer |
| End to end | `e2e/` | Sample apps, attack scripts, mock Zasp server |
| Fault injection | `e2e/chaos` | Gate 3 scenarios |
| Privacy | `e2e/privacy` | Gate 4 canary audit |
| Performance | `bench/` | Gate 2 |
| Held-out | External, CI only | Gate 1 on unseen cases |

## 6. Open decisions

1. Bridge mode needs a Zasp API token with `view` permission inside the application, which can read more than a sensor token. Acceptable as a temporary bridge, or wait for the firewall config endpoint?
2. Where the held-out corpus lives (private repository or CI secret store) and who reviews additions.
3. Whether M7 (Zen parity) should come before M6 (hardening). This plan hardens first so design partners can start earlier.
