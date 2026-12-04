# Prompts for the Coding Agent

One prompt. The agent works through every milestone on its own, using `progress.md` to keep its place. If a session ends, paste the same prompt again and it resumes.

## The prompt

```text
Build zasp-firewall by following docs/implementation-plan.md from start to finish. Work
on your own, one task after another, until every task in section 4 is done or recorded
as blocked. Do not wait for me between tasks or milestones.

Start here:
1. If AGENTS.md is not at the repository root, copy docs/AGENTS.md there unchanged, copy
   docs/cursor/eval-loop.mdc to .cursor/rules/eval-loop.mdc unchanged, and add a CLAUDE.md
   containing the single line @AGENTS.md.
2. Read AGENTS.md, then docs/implementation-plan.md, docs/eval-loop-setup.md,
   docs/design.md and docs/zasp-platform-api-requirements.md. Section 0 of the plan lists
   decisions that are final. Where design.md disagrees with the plan, the plan wins.
3. If progress.md exists, you are resuming: continue from the first unfinished task and
   do not redo finished work. If it does not exist, begin at task 0.1.

Milestone M0 comes first and builds the evaluation loop itself: the justfile, the
runner, the seven gate scripts, baseline.json, the schemas, the mock Zasp server and
the corpus runner. evals/thresholds.json already exists: read your pass marks from it
and do not edit it, except to switch a gate on when its milestone is complete. Before leaving M0, prove the loop catches each of these, then remove the
change: an unwrap() in crates/zasp-core, a loosened threshold, a skipped test, and a
planted canary value sent to the mock server. Record the four results in progress.md.
Every later task is judged by this loop, so do not move on until it works.

For every task after that, follow "How to do a task" in AGENTS.md: failing tests or
corpus cases first, implement, `just check` as you go, `just verify` green, update
progress.md, one commit per task. At the end of each milestone, enable its gates, run
`just verify`, open one pull request for the milestone, and carry on with the next
milestone on top of it.

The loop only means something if you keep it honest. So: never change a number in
evals/thresholds.json, never switch a gate off, never skip or weaken a test, and never
write corpus cases to fit your code. If a gate will not go green, that is a finding to
record, not a problem to make disappear.

Some things need a person and you should not wait on them. Record each under "Blocked"
in progress.md with exactly what is needed, and continue with tasks that do not depend
on it:
- the specification of Zasp's existing sensor ingest path (one exporter adapter in 6.2)
- the test against a real Zasp deployment (6.6)
- adding the CI check you create in M0 to the required checks on main
- held-out results: a separate private repository runs unseen cases against your
  branches; I will give you per-rule totals when I have them
- agreeing the ONNX classifier thresholds after you have measured them (5.4)

If a task is still red after three genuinely different approaches, follow "When you
cannot finish a task" in AGENTS.md.

Keep progress.md current enough that a fresh session could pick up from it with no
other context: finished tasks with their report summaries, the task in progress, and
the Blocked list.

When everything is done or blocked, give me a final report: tasks finished, tasks
blocked and what each needs, the last `just verify` and `just release` results, every
place a target in the plan was not met with the measured number, and anything in the
plan you now think is wrong.
```

## Notes

- Review the milestone M0 pull request closely. Everything afterwards is judged by the loop it creates.
- Held-out results appear in the Actions run summary of the private `zasp-firewall-heldout` repository. Give the agent the per-rule totals only, never the cases.
- After M0 merges, add the CI check it creates to the required checks on `main`.
