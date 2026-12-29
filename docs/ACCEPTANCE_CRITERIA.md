# Acceptance Criteria

Each criterion is pass/fail and points to the code or test that enforces it.

## 1. Review Agent (pre-fix triage)

| # | Criterion | Enforced by |
|---|---|---|
| R1 | Returns only `REAL_ISSUE`, `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW` as valid `TriageResult` JSON | `TriageResult` schema, `test_agents.py` |
| R2 | `REAL_ISSUE` includes guidance with at least one allowed file | schema validator |
| R3 | `FALSE_POSITIVE` names the neutralizing reason | schema validator |
| R4 | Confidence below 0.7 never proceeds to the Fix Agent | `ReviewAgent._enforce_rules`, `test_review_low_confidence_goes_to_human` |
| R5 | Evidence lines must exist in the provided code or data flow | `_known_lines`, `test_review_ungrounded_evidence_goes_to_human` |
| R6 | Invalid output twice gives `NEEDS_HUMAN_REVIEW`, never `REAL_ISSUE` | `test_review_invalid_twice_goes_to_human` |
| R7 | Triage never sees a fix | input is `AlertContext` only, `test_review_never_sees_fix_fields` |

## 1b. Review Agent (post-fix review)

| # | Criterion | Enforced by |
|---|---|---|
| P1 | Returns only `ACCEPTED`, `REJECTED` or `REQUIRES_HUMAN_REVIEW` | `FixReviewResult` schema |
| P2 | Reviews the code change and validation evidence, without the Fix Agent's explanation | `FixReviewRequest`, `test_review_rejection_retries_with_feedback` |
| P3 | Only reviews a fully validated fix for the same attempt | `test_post_fix_guards_before_model` |
| P4 | Missing or invented evidence and low confidence become human review | `test_post_fix_downgrades_weak_reviews`, `test_post_fix_rejects_unpassed_evidence` |
| P5 | A rejection retries with feedback within the shared 3-attempt limit | `test_review_rejections_share_attempt_limit` |

## 2. Fix Agent

| # | Criterion | Enforced by |
|---|---|---|
| F1 | Only runs for `REAL_ISSUE` | `FixRequest` validator, `test_fix_request_rejects_non_real_issue` |
| F2 | Returns `FIX_PROPOSED` with diff, files and explanation, or `CANNOT_FIX` with reason | `FixProposal` schema |
| F3 | Receives failed checks from earlier attempts | `Orchestrator._fix`, `test_retry_with_feedback_then_pass` |
| F4 | At most 3 attempts per alert | `FixRequest.attempt <= 3`, `test_three_failures_mark_failed` |
| F5 | Diffs are built from edits that match the shown code | `build_diff()`, `test_fix_rejects_bad_edits` |
| F6 | A rejected change is not proposed again | `test_fix_rejects_repeated_diff` |

## 3. Deterministic validation (no AI)

| # | Check | PASSED when | FAILED when | ERROR when |
|---|---|---|---|---|
| V1 | `policy` | Diff parses; files within `allowed_files`; `files_changed` matches diff; <= 3 files; <= 80 changed lines; no deletions | Any rule broken; suppression added (`# nosec`, `# noqa`, `lgtm`, `codeql[`, `# type: ignore`); protected path touched (`.github/`, CodeQL config/query files (`*codeql*.yml/.yaml/.ql/.qll/.qls`), tests, `conftest.py`, `pyproject.toml`, `setup.cfg`, ruff config) | - |
| V2 | `sandbox_apply` | `git apply -C1 --check` and `git apply -C1` succeed on the alert commit | Diff does not apply | Docker or image missing, repo download failed, dependency install failed, timeout |
| V3 | `compile` | `py_compile` succeeds on changed Python files | Syntax error | - |
| V4 | `ruff` | No new (file, rule) violations versus base | New violation | Ruff produced no JSON |
| V5 | `tests` | Passed >= base passed and failed <= base failed | Regression | No passing tests at base |
| V6 | `codeql_rescan` | CodeQL analysis exists for the pushed commit and no CodeQL run is still going | - | Push failed, workflow failed, timeout (20 min), API error |
| V7 | `alert_resolved` | No open instance of the alert on the autofix branch | Alert still open | API error |
| V8 | `no_new_alerts` | No new branch-only alert with severity medium/high/critical | New medium+ alert | API error |

Overall:
- `PASSED` only if all 8 are `PASSED` (Ruff may be `SKIPPED` only when no `.py` file changed).
- Any `FAILED` gives `FAILED` (retry). Otherwise any `ERROR` or missing check gives `ERROR` (human review).
- Enforced by `compute_overall()`; `test_overall_never_passes_with_missing_check`.
- Nothing is pushed before V1-V5 pass (`test_sandbox_failure_is_not_pushed`).

## 4. GitHub and PR

| # | Criterion | Enforced by |
|---|---|---|
| G1 | Each attempt uses a new branch `securefix/alert-{n}-a{attempt}-{run}` created from the alert commit | `branch_name()`, `commit_to_new_branch()` |
| G2 | PR is created only after `overall == PASSED` and review `ACCEPTED` | `Orchestrator._create_pr`, `test_review_human_or_error_blocks_pr` |
| G3 | PR is always a draft | `create_draft_pull` sends `draft: true`; `PullRequestInfo.draft` is `Literal[True]` |
| G4 | No merge, no alert dismissal | no such calls exist in `github/client.py` |
| G5 | PR body includes triage, fix explanation, all 8 check results and the review | `build_pr_body()` |

## 4b. Dashboard

| # | Criterion | Enforced by |
|---|---|---|
| U1 | Lists, searches and filters alerts; starts a run for selected alerts | `securefix/web/index.html`, browser check |
| U2 | Shows six progress steps per alert and the attempt number | `api.progress`, `test_api.py` |
| U3 | Result shows the problem, before and after code, checks, review and an optional PR link | `securefix/web/index.html`, browser check |
| U4 | Localhost only, cross-site writes refused, secrets not exposed | `create_app`, `test_api_guards`, `test_failed_run_hides_secrets` |

## 5. Traceability

| # | Criterion |
|---|---|
| T1 | Every alert produces `runs/{run_id}/alert-{n}.json` and `alert-{n}.trace.jsonl` |
| T2 | Every agent output records `model` and `prompt_version` |
| T3 | Every downgrade or failure has a human-readable `status_reason` |

## 6. End-to-end success (demo, 30-31 Dec)

| # | Criterion | Status |
|---|---|---|
| E1 | Offline E2E: real agents (fake LLM), real policy and sandbox, simulated GitHub/CodeQL produce a draft PR | done (`tests/test_e2e_offline.py`) |
| E2 | Offline E2E: ineffective first fix is retried with feedback and succeeds | done |
| E3 | Live run on `securefix-demo-target` produces at least 3 draft PRs with all 8 checks `PASSED` | blocked (needs a GitHub token with write access to the target) |
| E4 | `/report` alert ends as `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW` | pending live run |
| E5 | `pytest` passes with no API keys | done |
