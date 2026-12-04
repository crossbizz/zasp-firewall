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
- **The agent cannot change what "pass" means.** Thresholds, gate code and CI configuration are locked by a check the agent cannot edit.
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

The full file is at [AGENTS.md](./AGENTS.md) in this folder. Copy it to the repository root unchanged. It covers what the project is, the layout, the three commands, the steps for a task, the design rules, test and corpus conventions, and the files the agent must not change.

### 3.5 `.github/CODEOWNERS`

```
/evals/thresholds.json   @your-reviewer
/evals/baseline.json     @your-reviewer
/evals/gates/            @your-reviewer
/.github/                @your-reviewer
/AGENTS.md               @your-reviewer
```

## 4. One-time set-up (done)

This was carried out during planning, except for the one item marked not done.

| Item | State |
| --- | --- |
| `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/eval-loop.mdc` at the repository root | In place |
| `.claude/settings.json` stop hook | In place. Does nothing until the `justfile` exists |
| `evals/thresholds.json` | In place, with the plan's numbers. Every gate except hygiene starts disabled |
| `.github/CODEOWNERS` | In place, naming the repository owner |
| `.github/workflows/protected-paths.yml` | In place. See below |
| Branch protection on `main` | **Not done.** It could not be set from the planning session. Steps are below |
| Held-out repository | `crossbizz/zasp-firewall-heldout`, private, seeded for SQL injection only |

**The protected-paths check.** The repository has a single owner, so "a second person must approve" is not available. Instead, a workflow that always runs from the `main` branch's copy inspects each pull request's diff and fails if it modifies an existing file under `evals/gates/`, `.github/`, `.cursor/`, `.claude/`, or `evals/baseline.json`, `AGENTS.md`, `CLAUDE.md`. For `evals/thresholds.json` it allows exactly one kind of change: an `enabled` value going from `false` to `true`. New files are allowed, so milestone M0 can create the gate scripts and CI. When a protected file genuinely needs to change, the owner adds the label `eval-change-approved` to the pull request.

**The held-out repository.** Its workflow runs nightly and on demand. It checks out `main` and each open pull request branch of this repository (never forks) and calls:

```
python evals/runner.py --tier heldout --corpus-dir <dir> --report <file>
```

The report must contain per-rule totals only: attacks total and blocked, benign total and blocked. Results appear in that repository's Actions run summary. Passing the totals to the agent is manual: copy the totals, never the cases.

**No dedicated performance runner.** Gate 2 passes or fails on instruction counts and same-run comparisons, which are stable on shared runners. Absolute times are recorded in the report for information.

**Still to do now: protect `main`.** Until this is done the agent can push straight to `main` and skip the check. In the repository on GitHub: Settings, Branches, Add branch ruleset (or Add classic branch protection rule), target `main`, then switch on:

- Require status checks to pass, and add the check named `protected-paths`. It appears in the list after the first pull request has run it.
- Block force pushes.
- Restrict deletions.
- Do not allow bypassing these settings.

**Still to do, later:**

- After milestone M0 merges, add the new CI check to the required checks on `main`.
- Add held-out cases for the other rules before each one's gate is enabled. Use sources the development corpus does not use.
- The repository is public. Anyone can read the plan and the code. Change the visibility in the repository settings if that is not intended.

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
