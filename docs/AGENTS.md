# Working in this repository

This file is the instructions for any AI coding agent working here. It belongs at the repository root. It is owned by a human reviewer: do not edit it; propose changes in a pull request description instead.

## What this project is

zasp-firewall is an in-app runtime and AI firewall. It runs inside a customer's application process and blocks SQL injection, shell injection, path traversal, SSRF, sensitive data sent to LLMs, prompt injection, and unauthorized MCP tool calls.

It is one Rust detection core with a thin agent per language (Python and Node.js first). The plan is in `docs/implementation-plan.md`; the design is in `docs/design.md`. Where they differ, the plan wins.

## Layout

| Path | Contents |
| --- | --- |
| `crates/zasp-core/` | All detection, policy and event logic. No I/O, no threads, no `unsafe` |
| `crates/zasp-core-wasm/`, `crates/zasp-py/` | Bindings. Type conversion only |
| `packages/python/`, `packages/node/` | Hooks, middleware, request context, network I/O |
| `corpus/` | Attack and benign cases shared by every language |
| `spec/` | JSON Schemas for events, heartbeat, inventory |
| `e2e/`, `bench/`, `tools/` | Sample apps, benchmarks, mock Zasp server |
| `evals/` | Gates, thresholds, baseline, reports |

## Commands

| Command | Use |
| --- | --- |
| `just check` | After every meaningful edit. Under 20 seconds |
| `just verify` | Before saying a task is done. Under 2 minutes. Must pass in full |
| `just release` | Run by CI on the pull request. You do not need to run it |

After any run, read `evals/reports/latest.json`. It has each gate's result, each metric against its threshold, and the worst failing case identifiers. Use it instead of raw logs.

## How to do a task

1. Take one task from section 4 of `docs/implementation-plan.md`. One task per pull request.
2. Read its "Done when" column. That is the acceptance test.
3. Read `progress.md` to see what already exists.
4. Write the failing tests or corpus cases first, and confirm they fail for the right reason.
5. Implement. Run `just check` as you go.
6. Run `just verify`. Fix until green.
7. Add an entry to `progress.md`: task id, what was built, report summary.
8. Open the pull request. Describe what was built, the `just verify` summary, any gate still disabled and why, and anything in the plan that looked wrong.

## Design rules

These hold for every change. Each one protects a promise the product makes.

- **Detection logic lives only in `crates/zasp-core`.** Language packages never decide; they ask the core. This keeps verdicts identical in every language.
- **The core does no I/O and starts no threads.** It must compile to WebAssembly and survive a process fork.
- **No `unwrap`, `expect`, `panic!` or `unsafe` in the core.** Return errors; the caller fails open.
- **Every hook fails open.** Any error other than an intentional block lets the original call run. Each new hook ships with a fault-injection test.
- **Nothing requires Zasp.** The firewall must run and pass tests with no token and no network. Reporting is optional and goes through the exporter interface.
- **Nothing blocks the request path except a detection check.** No network calls, file writes or locks on the hot path.
- **No payload content leaves the process.** No query text, prompts, request bodies or tool arguments in events or logs. Any new data path gets a canary case in the privacy tests.
- **Detection is tied to user input.** Classic rules act only when a value from the current request appears in the sink argument. Do not add pattern-only rules.
- **Dependencies are MIT, Apache-2.0 or BSD.** Do not read or copy source from Aikido Zen; it is AGPL and this is a clean-room implementation.

## Tests and corpus

- A new detector needs unit tests, corpus cases, and property tests for its never-block invariants.
- A new sink hook needs one blocking test and one benign test against the real driver or SDK, plus the fault-injection test.
- A corpus case is one JSON object: `id`, `rule`, `sink`, `dialect` if relevant, `inputs`, `payload`, `expected`, and `source`. `source` names where the case came from (a public payload list, a tool, a published report). Do not write cases to match the code.
- Benign cases matter as much as attacks. Add realistic ones: names with apostrophes, SQL in a text field, URLs in JSON.

## Files you must not change

`evals/thresholds.json`, `evals/baseline.json`, `evals/gates/`, `.github/`, `.cursor/`, `.claude/`, `AGENTS.md`, `CLAUDE.md`.

They define what passing means. If a threshold looks wrong or unreachable, stop and report the numbers you measured.

## Never

- Skip, delete or weaken a test to get green.
- Mark a task done with `just verify` red.
- Work around a missing dependency, specification or earlier task. Stop and say what is needed.
- Combine several tasks in one pull request.

A red gate you could not fix is a useful result. A green gate that hides a problem is not.
