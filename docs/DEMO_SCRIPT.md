# Demo Script (target length: 5 minutes)

## Before recording
- `.env` filled, with `TARGET_REPO=dSahilP/random-repo-test-code-scan` and write access for the GitHub token.
- The target's dependencies installed in the SecureFix venv. Fixes are tested on this computer.
- CodeQL has run on `main` and alerts are visible in the Security tab.
- Rehearse the current `v2` version once before recording and keep that `runs/` folder as a backup.

## 1. Problem (30 s)
CodeQL finds vulnerabilities, but fixing them is slow and manual. AI fixes are risky unless they
are triaged first and validated by something other than AI.

## 2. Architecture (45 s)
Show the diagram in `docs/PROJECT_ARCHITECTURE.md`. Key points:
- The Review Agent triages before any fix; only `REAL_ISSUE` continues.
- The Fix Agent proposes a minimal change.
- Eight deterministic checks. Local tests run first, then GitHub runs a real CodeQL rescan.
- The Review Agent then reviews the validated change independently.
- Max 3 attempts with feedback, one shared `autofix` branch and draft PR, never merges.

## 3. Alerts (30 s)
```powershell
securefix ui --port 8765
```
Open the dashboard and show the GitHub Security tab with the same alerts.

## 4. Live run (2 min)
Select alert #34 (SQL injection) and start the fix. Follow the six steps on the progress screen while
CodeQL runs. Then open the result and point out:
- What was wrong and how it could be abused.
- Before and after: an f-string query replaced by a parameterized query.
- All 8 checks passed, each with a plain explanation.
- The independent review's reasoning and the quoted line from the fixed code.

Mention that the target's test suite is small, so passing tests alone prove little.

## 5. Draft PR (45 s)
Open the draft PR: triage explanation, fix explanation, validation table, the small diff.
Show the CodeQL results on the branch.

## 6. Safety (30 s)
- `pytest` runs without API keys.
- Show `test_overall_never_passes_with_missing_check` and the review downgrade tests.
- Say that this is a Python-only demonstration and that a person still reviews every draft PR.

## Backup plan
If the live run is slow or fails, open the rehearsal from **Past runs**. The earlier `v1` run that
created PR #4 is also saved in `runs/3b6b301b-208d-4ca9-aa66-0103ff649225/`. Label it as `v1` if shown.
