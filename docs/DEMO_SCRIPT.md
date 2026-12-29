# Demo Script (target length: 5 minutes)

## Before recording
- `.env` filled, Docker running, `securefix-sandbox:latest` built.
- `securefix-demo-target` pushed, CodeQL has run on `main`, alerts visible in the Security tab.
- Do one full rehearsal the day before; keep its `runs/` folder and PR links as a backup.

## 1. Problem (30 s)
CodeQL finds vulnerabilities, but fixing them is slow and manual. AI fixes are risky unless they
are triaged first and validated by something other than AI.

## 2. Architecture (45 s)
Show the diagram in `docs/PROJECT_ARCHITECTURE.md`. Key points:
- Agent 1 triages before any fix; only `REAL_ISSUE` continues.
- Agent 2 writes a minimal diff.
- Eight deterministic checks, including a real CodeQL rescan.
- Max 3 attempts with feedback, draft PR only, never merges.

## 3. Alerts (30 s)
```powershell
securefix alerts --repo <owner>/securefix-demo-target
```
Show the GitHub Security tab with the same alerts.

## 4. Live run (2 min)
```powershell
securefix run --repo <owner>/securefix-demo-target --all
```
While CodeQL runs, open `runs/<run_id>/alert-1.trace.jsonl` to show each step.
Point out:
- SQL injection: `REAL_ISSUE`, parameterized query, all 8 checks `PASSED`, draft PR.
- `/report`: `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW`, no code change.

## 5. Draft PR (45 s)
Open one draft PR: triage explanation, fix explanation, validation table, the small diff.
Show that the CodeQL check on the PR is green and the alert is fixed on the branch.

## 6. Safety (30 s)
- Run `pytest` (95 tests, no keys needed).
- Show `test_overall_never_passes_with_missing_check` and the policy suppression tests.

## Backup plan
If the live CodeQL run is slow, play the pre-recorded rehearsal and show its saved `runs/` records.
