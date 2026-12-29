# Acceptance Criteria

Each criterion is pass/fail and points to the code or test that enforces it.

## 1. Review Agent (pre-fix triage)

| # | Criterion | Enforced by |
|---|---|---|
| R1 | Returns only `REAL_ISSUE`, `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW` as valid `TriageResult` JSON | `TriageResult` schema, `test_agents.py` |
| R2 | `REAL_ISSUE` includes guidance with at least one allowed file | schema validator |
| R3 | `FALSE_POSITIVE` names the neutralizing reason | schema validator |
| R4 | Confidence below the configured threshold (default 0.7) never proceeds to the Fix Agent | `ReviewAgent._enforce_rules`, `test_review_low_confidence_goes_to_human` |
| R5 | Evidence lines must exist in the provided code or data flow | `_known_lines`, `test_review_ungrounded_evidence_goes_to_human` |
| R6 | Invalid output twice gives `NEEDS_HUMAN_REVIEW`, never `REAL_ISSUE` | `test_review_invalid_twice_goes_to_human` |
| R7 | Triage never sees a fix | input is `AlertContext` only, `test_review_never_sees_fix_fields` |
| R8 | Triage has a summary, and `REAL_ISSUE` has an exploit scenario and strategy | `test_review_requires_explanation` |

## 1b. Review Agent (post-fix review)

| # | Criterion | Enforced by |
|---|---|---|
| P1 | Returns only `ACCEPTED`, `REJECTED` or `REQUIRES_HUMAN_REVIEW` | `FixReviewResult` schema |
| P2 | Reviews the code change and validation evidence, without the Fix Agent's explanation | `FixReviewRequest`, `test_review_rejection_retries_with_feedback` |
| P3 | Only reviews a fully validated fix for the same attempt | `test_post_fix_guards_before_model` |
| P4 | Missing or invented evidence and low confidence become human review | `test_post_fix_downgrades_weak_reviews`, `test_post_fix_rejects_unpassed_evidence` |
| P5 | A rejection retries with feedback within the shared 3-attempt limit | `test_review_rejections_share_attempt_limit`, `test_e2e_retry_after_review_rejection` |
| P6 | `ACCEPTED` has six reasoning fields, a changed-line quote and the required checks | `test_post_fix_downgrades_weak_reviews`, `test_post_fix_repairs_weak_acceptance` |
| P7 | Quotes are traced to their origin | `test_post_fix_traces_quotes` |

## 2. Fix Agent

| # | Criterion | Enforced by |
|---|---|---|
| F1 | Only runs for `REAL_ISSUE` | `FixRequest` validator, `test_fix_request_rejects_non_real_issue` |
| F2 | Returns `FIX_PROPOSED` with diff, files and explanation, or `CANNOT_FIX` with reason | `FixProposal` schema |
| F3 | Receives failed checks from earlier attempts | `Orchestrator._fix`, `test_retry_with_feedback_then_pass` |
| F4 | At most 3 attempts per alert | `FixRequest.attempt <= 3`, `test_three_failures_mark_failed` |
| F5 | Diffs are built from edits that match the shown code | `build_diff()`, `test_fix_rejects_bad_edits` |
| F6 | A rejected change is not proposed again | `test_fix_rejects_repeated_diff` |
| F7 | Explanations and `CANNOT_FIX` reasons are non-blank | `test_fix_rejects_inconsistent_output` |

## 3. Deterministic validation (no AI)

| # | Check | PASSED when | FAILED when | ERROR when |
|---|---|---|---|---|
| V1 | `policy` | Diff parses; files within `allowed_files`; `files_changed` matches diff; <= 3 files; <= 80 changed lines; no deletions | Any rule broken; suppression added (`# nosec`, `# noqa`, `lgtm`, `codeql[`, `# type: ignore`); protected path touched (`.github/`, CodeQL config/query files (`*codeql*.yml/.yaml/.ql/.qll/.qls`), tests, `conftest.py`, `pyproject.toml`, `setup.cfg`, ruff config); a function, class or route removed | - |
| V2 | `sandbox_apply` | `git apply -C1 --check` and `git apply -C1` succeed on the alert commit | Diff does not apply | Git unavailable, repo download failed, timeout, no Python change, or the applied code differs from the reconstructed change |
| V3 | `compile` | `py_compile` succeeds on changed Python files | Syntax error | Timeout |
| V4 | `ruff` | No new (file, rule) violations versus base | New violation | Ruff failed to run, gave empty or malformed output, or timed out |
| V5 | `tests` | Every test that passed at base still passes, and totals are no worse | A previously passing test fails, errors, is skipped or is missing | No passing tests at base, or timeout |
| V6 | `codeql_rescan` | CodeQL analysis exists for the pushed commit and no CodeQL run is still going | - | Push failed, workflow failed, timeout (20 min), API error |
| V7 | `alert_resolved` | No open instance of the alert on the autofix branch | Alert still open | API error |
| V8 | `no_new_alerts` | No new branch-only alert with severity medium/high/critical | New medium+ alert | API error or unknown severity |

Overall:
- `PASSED` only if all 8 are `PASSED`.
- Any `FAILED` gives `FAILED` (retry). Otherwise any `ERROR` or missing check gives `ERROR` (human review).
- Enforced by `compute_overall()`; `test_overall_never_passes_with_missing_check`.
- Nothing is pushed before V1-V5 pass (`test_sandbox_failure_is_not_pushed`, `test_non_python_change_is_not_pushed`,
  `test_reconstruction_mismatch_blocks_push`).
- Sandbox child processes get only allowlisted environment variables (`test_sandbox_parts.py`).

## 4. GitHub and PR

| # | Criterion | Enforced by |
|---|---|---|
| G1 | Every attempt is committed to the shared `autofix` branch, and unaccepted attempts are reversed without force-pushing | `commit_to_branch()`, `restore_branch()`, `tests/test_autofix_branch.py` |
| G2 | PR is created only after `overall == PASSED` and review `ACCEPTED` | `Orchestrator._create_pr`, `test_review_human_or_error_blocks_pr` |
| G3 | PR is always a draft | `create_draft_pull` sends `draft: true`; `PullRequestInfo.draft` is `Literal[True]` |
| G4 | No merge, no alert dismissal | no such calls exist in `github/client.py` |
| G5 | PR body includes triage, fix explanation, all 8 check results and the review | `build_pr_body()` |
| G6 | Accepted fixes stack in one shared draft PR | `append_pr_body()`, `test_second_fix_joins_the_open_draft_pr` |

## 4b. Dashboard

| # | Criterion | Enforced by |
|---|---|---|
| U1 | Lists, searches and filters alerts; starts a run for selected alerts | `securefix/web/index.html`, browser check |
| U2 | Shows six progress steps per alert and the attempt number | `api.progress`, `test_api.py` |
| U3 | Result shows the problem, before and after code, checks, review and an optional PR link | `securefix/web/index.html`, browser check |
| U4 | Localhost only, cross-site writes refused, secrets not exposed | `create_app`, `test_api_guards`, `test_failed_run_hides_secrets`, `test_saved_runs_are_masked_and_malformed_ignored` |
| U5 | Checks and outcomes use plain language, with raw output in a collapsed section | `securefix/web/index.html`, browser check |

## 5. Traceability

| # | Criterion |
|---|---|
| T1 | Every alert produces `runs/{run_id}/alert-{n}.json` and `alert-{n}.trace.jsonl`, including after an unexpected error, and saves `context-{n}.json` once context is built |
| T2 | Every agent output records `model` and `prompt_version` |
| T3 | Every downgrade or failure has a human-readable `status_reason` |

## 6. End-to-end success (demo, 30-31 Dec)

| # | Criterion | Status |
|---|---|---|
| E1 | Offline E2E: real agents (fake LLM), real policy and sandbox, simulated GitHub/CodeQL produce a draft PR | done (`tests/test_e2e_offline.py`) |
| E2 | Offline E2E: ineffective first fix is retried with feedback and succeeds | done |
| E2b | Offline E2E: a review rejection is retried with feedback and succeeds | done (`test_e2e_retry_after_review_rejection`) |
| E3 | A live run on a CodeQL-scanned repository produces a draft PR with all 8 checks `PASSED` and an accepted review | done once with `v1` prompts (PR #4 on `dSahilP/random-repo-test-code-scan`); `v2` not yet run live |
| E4 | An alert that is not a real issue ends without a code change | shown in saved runs (#27 `FALSE_POSITIVE` under `review-v0`), although that alert is a case `review-v2` is meant to treat as real |
| E6 | Real OpenAI evaluation of the 12 section G scenarios in `SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md` | 11 of 12 passed after one correction pass |
| E5 | `pytest` passes with no API keys | done |
