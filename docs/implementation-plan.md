# Zasp In-App Firewall: Implementation Plan

This is the build plan: the end-user experience, the tasks in order, the test for each task, and the evaluation loop an AI coding agent runs while building. Architecture and detection design are in [design.md](./design.md); the Zasp platform contract is in [zasp-platform-api-requirements.md](./zasp-platform-api-requirements.md). Where this plan and `design.md` differ, this plan wins.

## 0. Decisions that shape this plan

1. **The firewall works on its own.** It protects the application with no Zasp account, no token and no network access. Policy comes from built-in defaults plus an optional local policy file.
2. **Zasp is for viewing findings.** If a token is set, detections, heartbeats and inventory are sent to Zasp. Nothing the firewall enforces depends on Zasp being reachable. Policy managed from Zasp is a later, optional feature.
3. **No hard dependency on any one ingest path.** Reporting goes through an exporter interface. Adapters: the proposed firewall endpoints, Zasp's existing private sensor ingest path (once its specification is shared), and a local JSON-lines file.
4. **Secure by default.** Input-correlated rules (SQL, shell, path, SSRF) block and sensitive-data rules redact out of the box. Prompt-injection heuristics start in monitor, because their false-positive rate has not been measured yet; this is a judgement call and one setting changes it.
5. **ONNX, Next.js, Prisma and Bedrock are in the first release** (milestone M5). This takes the first release past the PRD's eight weeks for a human team.
6. Hardening (M7) comes before Zen parity (M8).

## 1. What changed after reviewing the second plan

| Adopted | Why |
| --- | --- |
| Working against Zasp as it is today | Taken further than the second plan: the firewall needs nothing from Zasp to enforce (section 0), so no bridge mode or view token is required |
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
| LangChain hooks and a C ABI in the first release | Scheduled in M9. ONNX, Next.js, Prisma and Bedrock are now in the first release (M5) |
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

That is the whole set-up. `ZASP_URL` and `ZASP_TOKEN` are optional: without them the firewall protects the application exactly the same and writes detections to the application log. With them, the same detections also appear on the Zasp dashboard.

### 2.2 Configuration

Five environment variables, the same in every language, all optional. Finer control (per-rule modes, route exceptions, MCP allow and deny lists) goes in the policy file.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ZASP_URL` | none | Zasp deployment address. Only for viewing findings in Zasp |
| `ZASP_TOKEN` | none | Zasp token. Only for viewing findings in Zasp |
| `ZASP_FIREWALL_MODE` | `block` | `block`, `monitor` or `off`. `monitor` reports everything and blocks nothing |
| `ZASP_SERVICE` | package or folder name | Service name shown in Zasp |
| `ZASP_FIREWALL_POLICY_FILE` | `./zasp-firewall.toml` if present | Local policy file; reloaded when it changes |

### 2.3 Public API

Six names. Python uses snake case, Node camel case; nothing else differs.

| Function | Purpose |
| --- | --- |
| `protect()` | Start the firewall. Safe to call twice |
| `set_user(id, role=None)` | Attach the authenticated user to the current request |
| `set_agent(id)` | Attach the AI agent identity, as Zasp knows it |
| `set_tenant(id)` | Attach the tenant, for tenant IDOR checks (M8) |
| `on_block(handler)` | Customize the response to a blocked request |
| `FirewallBlockedError` | Raised at a blocked sink. Fields: `rule_id`, `request_id` |

### 2.4 What the developer sees

One line at start-up:

```
zasp-firewall 0.1.0 active · mode=block · hooks: fastapi, psycopg2, openai, mcp · zasp: not configured (findings in this log)
```

One line per detection:

```
zasp-firewall BLOCKED sql_injection · POST /orders/search · input body.filters.name · app/orders.py:88 · req_98234
```

A blocked HTTP request returns `403` with `{"error": "request_blocked", "request_id": "req_98234"}`. The rule is not revealed to the caller. A blocked MCP tool call returns a normal MCP tool error, so the model can continue.

`zasp-firewall doctor` (both languages) lists what is hooked and what was found but is unsupported, validates the policy file, and, if a token is set, checks connectivity and sends a test event that appears in Zasp. Its output ends with either "All good" or the one thing to fix.

### 2.5 Zasp console

| Screen | What the user does there |
| --- | --- |
| Set-up wizard | Pick a language, copy the two variables and one line, watch "waiting for first heartbeat" turn green, press "send test event" |
| Protection overview | See services protected, detections over time, and any instance that is unhealthy |
| Events | Filter by rule, service, route, user. Each event reads as a sentence: "A value from `body.filters.name` changed the structure of a SQL query at `app/orders.py:88`" |
| Event detail actions | Copy the policy-file line that enforces the rule or adds an exception for the route |
| Instances | Version, hooks active, last heartbeat, dropped events |
| Rules and kill switch | Read-only in the first release: Zasp shows each instance's effective policy. Editing policy from Zasp is a later, optional feature |

## 3. Evaluation loop for the building agent

### 3.1 Commands

| Command | Time | When | What runs |
| --- | --- | --- | --- |
| `just check` | under 20 s | After every edit | Gate 0, unit tests for changed crates and packages, changed corpus files |
| `just verify` | under 2 min | Before a task is marked done | Gates 0 to 6 on the development corpus, written to `evals/reports/latest.json` |
| `just release` | under 15 min | CI on every pull request | Everything in `verify`, plus load benchmarks, soak, fuzz, compatibility matrix, baseline comparison |

`evals/reports/latest.json` lists each gate with pass or fail, each metric against its threshold, and the five worst failing case identifiers. The agent reads this file instead of raw logs.

### 3.2 Gates

| Gate | Passes when |
| --- | --- |
| 0. Hygiene | Formatters and linters clean; no `unwrap`, `expect`, `panic!` or `unsafe` in `zasp-core`; no skipped tests; test count not below baseline; in `thresholds.json` no number differs from the main branch and no gate goes from enabled to disabled; no detector logic in `packages/` |
| 1. Detection | Every sink in the hook table has an end-to-end attack test and a benign test (a sink with no test fails the gate); attack corpus blocked at 99% or better per classic rule; false-positive suite at zero blocks; guardrail rules at 99% precision and 95% recall; MCP cases at 100% |
| 2. Performance | No-input allow path under 1 µs; classic check P99 under 50 µs at 4 KB; LLM scan P99 under 1 ms per 32 KB; sample apps lose under 3% throughput and add under 1 ms P99; added memory under 30 MB; no metric more than 10% worse than baseline |
| 3. Fail-open | Zero application-visible errors with panics injected into every detector, Zasp down, slow, or returning 5xx, 429 or garbage, invalid config, full buffer, fork after start |
| 4. Privacy | Canary values (SSN, card number, API key, SQL literal, prompt text) placed in attack traffic never appear in any byte sent to the mock Zasp server; the token never appears in logs |
| 5. Parity | Rust, Python and Node return identical verdict, rule and redacted text for every corpus case |
| 6. Standalone and reporting | With no token and the network disabled, sample apps block the attack suite and make zero outbound connections; with a token, events, heartbeat and inventory reach the mock server and validate against `spec/`; the same suite passes through each exporter adapter; a policy-file change applies without restart |

Two measurement rules keep Gate 2 from being flaky. In `check` and `verify`, performance is measured as instruction counts for microbenchmarks and as an interleaved with-and-without comparison in the same run for sample apps, so a busy machine does not fail the gate. Absolute times are recorded in the report for information; they do not fail a gate, because shared CI runners are too noisy.

`release` also runs mutation testing on the detectors: at least 80% of injected faults must be caught by the tests. This guards against tests that pass without checking anything.

Set-up instructions are in [eval-loop-setup.md](./eval-loop-setup.md).

The held-out corpus is not part of `release`. It runs nightly from its own private repository against `main` and open pull request branches, and reports totals there.

### 3.3 Rules that keep the loop honest

- **Test first.** A task starts by adding corpus cases or tests that fail, then the code.
- **Thresholds are locked.** The numbers in `evals/thresholds.json` are set by a person. CI compares the file to the main branch and fails on any changed number or any gate switched off. The building agent may switch a gate on when its milestone is complete, nothing else.
- **Held-out corpus is outside the repository.** It lives in a separate private repository whose own workflow runs it against this code and shows only per-rule totals. Case contents never reach the agent.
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
| 0.2 | `evals/runner`, gate scripts reading the existing `evals/thresholds.json`, `baseline.json`, Gate 0 checks, `progress.md` | A deliberately added `unwrap` in the core and a loosened threshold each fail CI |
| 0.3 | `spec/`: JSON Schemas for events, heartbeat, inventory, config | Schemas validate; example documents in the requirements doc pass them |
| 0.4 | Mock Zasp server: firewall endpoints, the five existing read endpoints, fault injection, canary scanner | Its own tests cover 200, 304, 401, 429, 5xx, slow response, and rejection of a payload containing a canary |
| 0.5 | Corpus format and runner; 50 seed cases per classic rule with sources. The runner also accepts `--tier heldout --corpus-dir <dir> --report <file>` and writes per-rule totals only (attacks total and blocked, benign total and blocked) | Runner reports 0% detection against a stub engine; the held-out mode produces a totals-only report from a sample directory |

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

### M5. Next.js, Prisma, Bedrock and the ONNX classifier

| Task | Build | Done when |
| --- | --- | --- |
| 5.1 | Next.js: App Router and Pages Router request context; bundler plugin or automatic externalizing so hooked packages are not bundled | Sample Next.js app built for production blocks the attack suite; a build that bypasses the hooks is detected and reported at start-up |
| 5.2 | Prisma: raw query methods, and the driver-adapter path through the hooked drivers | Raw-query injection blocked; ordinary Prisma queries produce zero blocks in Prisma's own test suite |
| 5.3 | Bedrock: `boto3` and the AWS SDK for JavaScript, Converse and InvokeModel, streaming | Stub endpoint receives redacted text; block raises before any network call |
| 5.4 | ONNX prompt-injection classifier as an optional package (`zasp-firewall[ml]`, `@zasp/firewall-ml`); model pinned by hash; runs in a worker so the Node event loop is not blocked; 20 ms deadline then allow | Paraphrased-injection set: detection and false-positive rates recorded and above the thresholds agreed after the first measurement; P99 under 25 ms; memory under 150 MB; the base package size and memory are unchanged when the extra is not installed |

### M6. Reporting and developer experience

| Task | Build | Done when |
| --- | --- | --- |
| 6.1 | Policy: built-in defaults, policy file, reload on change, invalid file rejected with the previous policy kept | Mode change in the file takes effect in a running app; Gate 6 standalone test green |
| 6.2 | Exporter interface with adapters: firewall endpoints, local JSON-lines file, and the existing Zasp sensor ingest path once specified | The same end-to-end suite passes through each adapter |
| 6.3 | Heartbeat and inventory payloads | Schema-valid at the mock server; dropped events and disabled hooks reported |
| 6.4 | Start-up line, detection line, default 403 body, `on_block`, `set_user`, `set_agent` | Snapshot tests of each output |
| 6.5 | `zasp-firewall doctor` in both languages | Reports each failure mode with one fix; test event reaches the mock server |
| 6.6 | Test against a real Zasp deployment | Checklist run by a person |

### M7. Hardening and release

| Task | Build | Done when |
| --- | --- | --- |
| 7.1 | Micro and load benchmarks wired to Gate 2 | Thresholds met; regression over 10% fails CI |
| 7.2 | Compatibility matrix: Python 3.10 to 3.13, Node 18 to 24, two latest majors of each framework and driver | Nightly job green |
| 7.3 | Soak: 24 hours with 1% attack traffic; prefork, reload and shutdown tests | No memory, thread or handle growth; shutdown flush bounded at 500 ms |
| 7.4 | Coexistence with common APM agents | Sample apps pass with each agent loaded |
| 7.5 | Comparison run against Zen on the shared sample apps | Results recorded; detection at least equal |
| 7.6 | Wheels and npm package with signed provenance; quickstart documentation | Fresh machine reaches a first blocked attack in under 5 minutes by following the quickstart |

### M8. Zen parity

| Task | Build | Done when |
| --- | --- | --- |
| 8.1 | NoSQL injection; `pymongo`, `motor`, `mongodb` hooks | Corpus at threshold |
| 8.2 | Prototype pollution guard at Node ingress | Corpus at threshold |
| 8.3 | Blocked users, IP ranges and bot lists from the policy file, enforced at ingress | Integration tests |
| 8.4 | Rate limiting per route, by user or IP | Limit enforced within 5% under concurrent load |
| 8.5 | Attack-wave detection, monitor by default | One correlated event per wave |
| 8.6 | Tenant IDOR: SQL parser, `set_tenant`, protected-table config, monitor first | Corpus at threshold across joins, subqueries, inserts; unparseable SQL is allowed and counted |
| 8.7 | Route inventory from observed requests | Routes and methods appear in inventory |

### M9. Breadth and remote policy

Google and Mistral SDKs; LangChain tool hooks; optional policy management from Zasp (config endpoint with `ETag`, kill switch, rule editing in the console); C ABI library with a smoke test and the first additional language (Java).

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
| Held-out | Private `zasp-firewall-heldout` repository, nightly | Gate 1 on unseen cases; totals only |

## 6. Open items

1. The specification of Zasp's existing sensor ingest path, needed to write that exporter adapter (task 6.2). Until then the firewall-endpoint and file adapters are built and tested.
2. Held-out cases for every rule other than SQL injection, added to the private `zasp-firewall-heldout` repository before that rule's gate is enabled.
3. Confirm the default for prompt-injection heuristics: monitor (this plan) or block.
