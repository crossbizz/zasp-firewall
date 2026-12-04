# Prompts for the Coding Agent

Two prompts. Use the first once, to build the evaluation loop. Use the second for every task after that, one task per session and per pull request.

## 1. Kickoff prompt (milestone M0, run once)

```text
You are starting the build of zasp-firewall, an in-app runtime and AI firewall with a
Rust detection core and thin Python and Node.js agents. The repository currently holds
only planning documents. Your job in this session is milestone M0: build the evaluation
loop and contracts that every later task will be checked against. Do not start any
detector or agent code yet.

Read these first, in this order:
1. docs/implementation-plan.md  - the plan. Section 0 lists decisions that are final.
   Section 3 defines the loop and the seven gates. Section 4 lists the tasks.
2. docs/eval-loop-setup.md      - starting content for the loop files.
3. docs/design.md               - architecture and detection design. Where it disagrees
   with implementation-plan.md, the plan wins.
4. docs/zasp-platform-api-requirements.md - payload shapes for the mock Zasp server.

Do tasks 0.1 to 0.5 from section 4 of the plan, in order. Each row has a "Done when"
column; that is the acceptance test, and a task is not done until it is met.

What to produce:
- Workspace for Rust (Cargo), Python (maturin) and Node (TypeScript), plus a justfile
  with three commands: check (under 20 s), verify (under 2 min), release (CI).
- evals/runner.py and one script per gate (g0 to g6) under evals/gates/. Gates that have
  nothing to measure yet must exist, be disabled in evals/thresholds.json, and report
  "disabled" rather than "passed".
- evals/thresholds.json with the thresholds from section 3.2 of the plan, and
  evals/baseline.json. The runner writes evals/reports/latest.json in the shape shown in
  eval-loop-setup.md: totals and at most five worst cases per gate, no raw logs.
- Gate 0 fully working now: formatters and linters, no unwrap/expect/panic!/unsafe in
  crates/zasp-core, no skipped tests, test count not below baseline, thresholds.json
  unchanged from the main branch, no detection logic under packages/.
- spec/ JSON Schemas for events, heartbeat and inventory, validated against the example
  documents in the requirements doc.
- A mock Zasp server under tools/ with fault injection (5xx, 429, slow, garbage) and a
  canary scanner that rejects any request containing a planted secret value.
- The corpus format and runner, with 50 seed cases per classic rule. Every case records a
  source (public payload list, tool output, or published report). Do not invent cases to
  fit code that does not exist yet.
- Copy docs/AGENTS.md to the repository root unchanged. It is written by the project
  owner; do not rewrite it. Copy docs/cursor/eval-loop.mdc to .cursor/rules/eval-loop.mdc
  unchanged as well. Then add CLAUDE.md (one line: @AGENTS.md),
  .github/workflows/ci.yml, .github/CODEOWNERS and progress.md, using the content in
  eval-loop-setup.md as the starting point.

Prove the loop works before you finish. Show that each of these fails CI or `just check`,
then remove the change:
- an unwrap() added to crates/zasp-core
- a threshold loosened in evals/thresholds.json
- a test marked as skipped
- a planted canary value sent to the mock server

Constraints, and why:
- The firewall must work with no Zasp account and no network, so nothing you build may
  require a token or a reachable server to run or to pass tests.
- The Rust core does no I/O and starts no threads, because it must also compile to
  WebAssembly and survive a fork in Python.
- All detection logic belongs in crates/zasp-core. The language packages only hook,
  carry request context, and do network I/O. This is what keeps verdicts identical
  across languages.
- Dependencies must be MIT, Apache-2.0 or BSD licensed. Do not read or copy source code
  from Aikido Zen; it is AGPL and this is a clean-room implementation.

Some steps need a person and are not yours to do: branch protection, the CODEOWNERS
reviewer name, the separate held-out corpus repository, and the dedicated performance
runner. List them at the end as a checklist for me.

Open one pull request for M0. In its description give: what each of tasks 0.1 to 0.5
produced, the output of `just verify`, the four failure demonstrations above, anything
in the plan you found ambiguous or wrong, and the checklist of human steps. If a
"Done when" condition cannot be met, say so plainly rather than adjusting the condition.
```

## 2. Task prompt (every task after M0)

Replace `N.N` with the task number.

```text
Do task N.N from section 4 of docs/implementation-plan.md. Follow AGENTS.md.

Before writing code, read the task row and its "Done when" column, the parts of
docs/design.md that cover it, and progress.md to see what already exists.

Work in this order:
1. Add the failing tests or corpus cases that express "Done when". Every corpus case
   needs a source. Run them and confirm they fail for the right reason.
2. Implement until they pass. Run `just check` after each meaningful edit and read
   evals/reports/latest.json rather than raw logs.
3. Run `just verify`. It must pass in full, not only the tests you added.
4. Update progress.md with the task id, what was built, and the report summary.
5. Open one pull request for this task only.

Rules that do not bend, and why:
- Do not edit evals/thresholds.json, evals/baseline.json, evals/gates/ or .github/. They
  define what passing means and are changed only by a person. If a threshold looks wrong
  or unreachable, stop and explain in the pull request with the numbers you measured.
- Do not skip, delete or weaken a test to get green. A red gate you could not fix is a
  useful result; a green gate that hides a problem is not.
- Detection logic goes in crates/zasp-core only.
- Every sink hook must fail open: any error other than an intentional block lets the
  original call proceed. Add the fault-injection test with the hook, not later.
- Nothing may require a Zasp token or network access to run.
- No payload content (query text, prompts, request bodies, tool arguments) in events or
  logs. Add canary cases to the privacy tests for any new data path.

If the task depends on something missing (an earlier task not merged, a specification
not provided, a decision in the plan that looks wrong), stop and tell me what is needed
instead of working around it.

In the pull request description give: what was built, the `just verify` summary, any
gate that is still disabled and why, and anything you would do differently.
```

## 3. Notes on using them

- Run the kickoff prompt on its own and review that pull request closely. Everything afterwards is judged by the loop it creates.
- After M0 merges, do the human steps it lists before starting milestone M2. Milestone M1 can proceed without the held-out repository.
- When all tasks in a milestone are merged, switch that milestone's gates to `"enabled": true` in `evals/thresholds.json` yourself.
- Tasks within a milestone can run in parallel sessions when they touch different packages (for example 2.4 Python sinks and 2.5 Node sinks). Core tasks should merge first.
