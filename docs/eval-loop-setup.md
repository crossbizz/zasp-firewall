# Setting Up the Evaluation Loop for an AI Coding Agent

This is the how-to for section 3 of [implementation-plan.md](./implementation-plan.md). It works with any coding agent that can run shell commands. The agent-specific part is two small files at the end.

## 1. How the loop works

```
agent edits code ──► just check (seconds) ──► fail: agent reads the report, fixes
                              │ pass
                              ▼
                     just verify (minutes) ──► fail: agent reads the report, fixes
                              │ pass
                              ▼
                     pull request ──► CI: just release ──► fail: totals only, back to agent
                              │ pass
                              ▼
                     human review ──► merge ──► CI updates baseline
```

Three things make it trustworthy:

- **The agent runs the checks; CI decides.** Local commands are for fast feedback. Only CI on the pull request counts.
- **The agent cannot change what "pass" means.** Thresholds, gate code and CI configuration need human approval to change.
- **Some tests are ones the agent has never seen.** The held-out corpus is run where the agent has no access.

## 2. The gates, and whether they are the right ones

There are seven (numbered 0 to 6). They are the right dimensions for this product: each maps to a promise the firewall makes.

| Gate | Promise it protects |
| --- | --- |
| 0. Hygiene | The code stays reviewable and the loop is not being gamed |
| 1. Detection | Attacks are stopped; legitimate traffic is not |
| 2. Performance | The application is not slowed down |
| 3. Fail-open | The firewall never breaks the application |
| 4. Privacy | No payload leaves the process |
| 5. Parity | Every language gives the same verdict |
| 6. Standalone and reporting | Protection works with no Zasp; findings arrive when a token is set |

Four corrections were made to the first version of the gates, and they are already in the plan:

1. **Sink coverage added to Gate 1.** A detector can score 99% on the corpus while a driver hook silently fails to attach. Every sink in the hook table must have its own end-to-end attack test.
2. **Gate 6 rewritten.** It used to test policy sync from Zasp. It now tests that the firewall protects with no network and that reporting is optional.
3. **Gate 2 measured relatively in local runs.** Wall-clock thresholds fail randomly on a busy machine, and a flaky gate teaches an agent to retry until green. Local runs use instruction counts and same-run comparisons; absolute times are checked only on a dedicated CI runner.
4. **Mutation testing added to `release`.** It checks that the tests the agent wrote would actually catch a broken detector.

One caveat: the numeric thresholds (99% detection, 50 µs, and so on) are targets chosen before any code exists. Expect to adjust them once after milestone M1 produces the first real measurements. That adjustment is a human decision.

## 3. Files to create

```
AGENTS.md                      instructions the agent reads every session
justfile                       check, verify, release
evals/
  thresholds.json              pass marks per gate, with a per-milestone "enabled" flag
  baseline.json                test count and performance, written by CI only
  runner.py                    runs gates, writes reports/latest.json
  gates/g0_hygiene.py … g6_standalone.py
  reports/                     git-ignored
corpus/                        development cases, visible to the agent
.github/workflows/ci.yml       runs just release on every pull request
.github/CODEOWNERS             human ownership of the files that define "pass"
```

Creating these is tasks 0.1 and 0.2 of the plan, so the agent's first job is to build its own loop. Review that first pull request more carefully than any other.

### 3.1 `justfile`

```make
check:
    python evals/runner.py --tier check --changed-only

verify:
    python evals/runner.py --tier verify

release:
    python evals/runner.py --tier release
```

### 3.2 `evals/thresholds.json`

Gates are switched on as milestones land, so the loop is green from day one and tightens over time.

```json
{
  "g0_hygiene":   { "enabled": true },
  "g1_detection": { "enabled": false, "attack_block_rate_min": 0.99, "false_positive_blocks_max": 0,
                    "rules": ["sql_injection"] },
  "g2_performance": { "enabled": false, "classic_check_p99_us_max": 50, "regression_max": 0.10 },
  "g3_fail_open": { "enabled": false, "app_visible_errors_max": 0 },
  "g4_privacy":   { "enabled": false, "canary_hits_max": 0 },
  "g5_parity":    { "enabled": false, "mismatches_max": 0 },
  "g6_standalone": { "enabled": false, "outbound_connections_without_token_max": 0 }
}
```

### 3.3 `evals/reports/latest.json`

What the agent reads after a run. Short on purpose: totals and the worst five cases, not logs.

```json
{
  "tier": "verify",
  "passed": false,
  "gates": [
    { "id": "g1_detection", "passed": false,
      "metrics": { "sql_injection.block_rate": { "value": 0.964, "min": 0.99 } },
      "worst_cases": ["sqli-pg-0412", "sqli-pg-0077", "sqli-my-0031"] }
  ]
}
```

### 3.4 `AGENTS.md`

```markdown
# Working in this repository

1. Pick the next unchecked task in docs/implementation-plan.md. One task per pull request.
2. Write the failing test or corpus cases first. Every corpus case needs a `source`.
3. Run `just check` after each edit. Read evals/reports/latest.json, not raw logs.
4. Run `just verify` before saying a task is done. It must pass.
5. Update progress.md with the task id and the report summary.

Never: edit evals/thresholds.json, evals/baseline.json, evals/gates/ or .github/;
skip or delete a test to get green; put detection logic in packages/ (it belongs in crates/zasp-core).
If a threshold looks wrong, stop and say so in the pull request.
```

### 3.5 `.github/CODEOWNERS`

```
/evals/thresholds.json   @your-reviewer
/evals/baseline.json     @your-reviewer
/evals/gates/            @your-reviewer
/.github/                @your-reviewer
/AGENTS.md               @your-reviewer
```

## 4. One-time set-up by a person

1. **Branch protection on `main`**: require the CI check, require code-owner review, no direct pushes.
2. **Create the held-out repository** (private, for example `zasp-firewall-heldout`). It holds the unseen corpus and its own workflow.
3. **Run held-out tests from that repository, not this one.** Its workflow is triggered when a pull request opens here, checks out the pull request, runs the corpus against it, and posts back only a status with per-rule totals. The agent's credentials must not have access to that repository or its logs. Running the held-out corpus inside this repository's CI is not enough, because code under test could print the cases.
4. **Seed the held-out corpus** with cases from sources the development corpus does not use. Add to it whenever a real-world miss or false positive is found. Never copy a held-out case into `corpus/`.
5. **Dedicated runner for performance** (any fixed machine type) so absolute timing in `release` is stable.
6. **Baseline update job**: on merge to `main`, CI writes the new test count and performance numbers to `evals/baseline.json`.

The held-out repository can wait until milestone M2. Until then Gate 1 measures only cases the agent can see, which is acceptable for the first SQL slice but not beyond it.

## 5. Agent-specific wiring

Keep `AGENTS.md` as the single source of instructions and point each tool at it.

**Claude Code.** A `CLAUDE.md` containing one line, `@AGENTS.md`, plus a stop hook in `.claude/settings.json` so a session cannot end with a red check:

```json
{
  "hooks": {
    "Stop": [
      { "hooks": [ { "type": "command", "command": "just check 1>&2 || exit 2" } ] }
    ]
  }
}
```

Exit code 2 sends the output back to the agent as feedback and keeps it working.

**Cursor.** A rule file `.cursor/rules/eval-loop.mdc` with `alwaysApply: true` whose body says to follow `AGENTS.md`. Cursor's hooks can run the same `just check` command.

**Any other agent.** Tell it to read `AGENTS.md`. CI enforces the rest regardless of tool.

## 6. Running it day to day

- Start each session with: "Do task N.N from docs/implementation-plan.md. Follow AGENTS.md."
- Review each pull request in this order: any change under `evals/` or `.github/` (there should be none), the test and corpus diff, the report summary in `progress.md`, then the code.
- When a milestone's tasks are all merged, a person flips that milestone's gates to `"enabled": true` in `thresholds.json`.
- If the agent passes locally but fails held-out, give it only the rule name and the totals. It should add development cases of the same kind from a new source and generalize, not guess at the hidden cases.
