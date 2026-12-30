# Stage 3 completion report

Stage 3 is complete. A finished run or a draft pull request is not treated as a fixed vulnerability. Stored pipeline statuses were not overwritten. Stage 4 was not started.

## What changed

- `securefix/outcomes.py` derives a read-only outcome from the saved alert record and, separately, from GitHub pull-request lookup data.
- `GET /api/runs/{run_id}/alerts/{number}` returns that derived outcome and leaves the saved JSON file unchanged.
- `GET /api/pulls` decides human approval from the latest current decisive review. `COMMENTED` and `PENDING` are not approval. Lookup failure stays separate from an empty review list.
- The result page shows triage, AI recommendation, validation, independent review, execution, human decision, pull-request state, and remediation outcome next to the existing check details.
- The pull-request page shows draft, merge, lookup, and reviewer fields when GitHub returns them.
- Confirmation binding and the one-active-run rule were kept. A consumed confirmation cannot start another run. A new confirmation can start a later run after the earlier run finishes.
- Shared draft pull-request reuse remains covered by the existing orchestrator test. No real GitHub pull request was created, updated, or merged during this stage.

## Outcome rules

- `PR_CREATED` maps to `draft_pr_created`.
- Validation is a pass only when every required check is present and `PASSED`.
- A missing, skipped, errored, or unconfigured mandatory check is unavailable validation, not a pass.
- Human approval is yes only when the latest current decisive review is `APPROVED`.
- A later `CHANGES_REQUESTED` overrides an earlier approval.
- A dismissed review is ignored. A review is treated as outdated only when GitHub returns a `commit_id` that differs from the pull-request head.
- Merge is reported only when GitHub returns a boolean `merged` value.
- SecureFix still never merges.

## Browser check

Read-only checks were done on the local dashboard.

- Alerts listed existing findings, including Draft PR created, Needs human review, Failed, and False positive.
- Fixes opened with no alerts selected and did not start a fix.
- Saved result for alert 34 showed Draft PR created, validation passed, independent review accepted, human GitHub decision Unknown, pull request draft, and remediation `draft_pr_created`.
- Saved result for alert 19 showed Needs human review, validation unavailable, independent review not run, and the unavailable checks.
- Pull requests showed alerts 32 and 34 as draft, not merged, lookup ok, and human approval Unknown.
- History still showed retrieval saves from verified persistence. `session-001` remained history-save incomplete because local artifacts are missing.

No AI Fix was started, and no pull request was created, updated, or merged, during this verification.

## Persistence after Stage 3

Stage 2 persistence tests were rerun with the Stage 3 tests. The full suite passed: 291 tests.

Overview and History still report the latest retrieval history save as complete. During Stage 3 verification the latest local retrieval was `dc81f668-e0b1-4bab-874e-c158695b95ed` for `dSahilP/random-repo-test-code-scan` on `refs/heads/main`, created at `2026-12-30T11:38:22.738557+00:00`. That retrieval was not started by this Stage 3 browser check. `session-001` remained in MySQL with the same inspected fields and was still reported incomplete.

## Unresolved issues

- `session-001` origin is still unresolved. The row was not deleted, recreated, or repaired.
- Original retrieval failure times remain unavailable where no timestamp was stored.
- Reconciliation locks remain in-process only. Other leftover dashboard processes were still present on ports 8002, 8765, and 8777. Cross-process locking was not added.
- Live pull requests 4 and 6 returned no current decisive review, so human approval stayed Unknown. No reviewer was invented.
- Confirmation ids are kept in the dashboard process memory. A server restart clears unused confirmations.
- History still lists unexplained remediation rows such as `run-001`, `r1`, and `run`. Those rows were not rewritten.
- A finished execution, a passed validation, an accepted AI review, and a draft pull request still do not mean the vulnerability is fixed.
