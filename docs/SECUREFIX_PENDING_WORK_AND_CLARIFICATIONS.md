# SecureFix AI: Pending Work and Clarifications

Current repository state for Phase 0: 30 Dec 2026, commit `8e181cdc43836210f52c0f968deac601aa0f2fd1`. The current product assessment is [SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md](SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md). The target design is [SECUREFIX_TARGET_ARCHITECTURE.md](SECUREFIX_TARGET_ARCHITECTURE.md). The later phases are in [SECUREFIX_IMPLEMENTATION_ROADMAP.md](SECUREFIX_IMPLEMENTATION_ROADMAP.md).

Sections A to J below are the original 29 Dec assessment of commit `9117b17`. They are kept as history. Their opening summary, test counts and live-run status are no longer the current product state. Section K records later changes. Section L records what remains after the 30 Dec Phase 0 assessment.

Original assessment date: 29 Dec 2026. Original repository commit: `9117b17fe014c28678ed8c8ff8f60ed464d5b830`.

Evidence labels:

- **[Code]** Source-code evidence
- **[Test]** Automated test evidence (includes small offline probes run during this assessment)
- **[Run]** Saved-run evidence from `runs/`
- **[Live]** Live external-service or environment evidence observed during this assessment
- **[Rec]** Assumption or recommendation

I use [Live] only for observations made during this assessment. Earlier live executions are labelled [Run].

## A. Executive summary

SecureFix AI has a working two-agent pipeline structure, but no saved run has completed the full path to a draft PR, and the post-fix review has never run against a real model. The project is at the prototype stage. [Run] [Code]

- **What works live:** alert retrieval, SARIF data flow, source retrieval, triage, one `fix-v1` fix proposal, and the first five validation checks in the local sandbox. [Run] [Live]
- **What blocks the end-to-end path:** GitHub rejects `POST /repos/dSahilP/random-repo-test-code-scan/git/trees` with HTTP 403. The three CodeQL checks, the post-fix review and draft PR creation therefore have no live result. [Run]
- **Tests:** 132 offline tests pass and Ruff is clean. The model, GitHub writes and CodeQL rescans are mocked or simulated in those tests, so they show wiring and deterministic rules only. [Test]
- **Real-model evidence for the current prompts:** one `review-v1` triage and one `fix-v1` fix on alert #34. There are no `fix-review-v1` runs. [Run]
- **Main code gaps:** weak conditions on review evidence, a silent pass in the Ruff check when Ruff cannot start, an unisolated local sandbox that inherits the host environment, and uncaught errors that abort a whole run. [Code] [Test]
- **Next step:** restore GitHub write access, then run one complete alert through to a draft PR before the wider real-model evaluation. [Rec]

### Scope and limits

- This assessment made no paid OpenAI calls and no GitHub writes. Real-model evidence comes only from the eight run folders already in `runs/`.
- Plain `requests` calls from the assessment shell failed certificate verification against `api.github.com`. I made read-only GitHub calls through `GitHubClient` with certificate verification using the operating system trust store. No project code was changed. [Live]
- The user's already running `securefix ui --port 8765` process returned 34 alerts from its own `GET /api/alerts`, which indicates that process reached GitHub normally. [Live]
- Run records do not store the sandbox mode, token usage, cost, raw model output or whether a repair round occurred. [Code]

### Repository state

| Check | Before | After |
|---|---|---|
| `git status --short --branch` | `## main...origin/main`, clean | `## main...origin/main` and `?? docs/SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md` |
| `git log -1` | `9117b17fe014c28678ed8c8ff8f60ed464d5b830 Securefix ai changes` | unchanged |
| Stash | none | none |
| Files changed or created | none | only this report |
| Commit or push | none | none |

Existing `.pytest_cache`, `.ruff_cache` and `securefix/__pycache__` entries predate this assessment (latest 29 Dec 2026, 11:06). Python bytecode was disabled and pytest's temporary directory was under `%TEMP%`. [Live]

## B. Implementation status matrix

"IMPLEMENTED AND VERIFIED" means the stated behaviour has evidence in the environment it is meant for. Components backed only by mocks are "IMPLEMENTED BUT NOT VERIFIED" where a real service is the point of the component. Narrow deterministic mechanisms can be verified by tests alone. [Rec]

| Component | File path | Evidence | Status | Remaining action |
|---|---|---|---|---|
| JSON contracts | `securefix/schemas.py`, `schemas/` | [Code] [Test] 8 contracts, 17 schema tests | IMPLEMENTED AND VERIFIED | Obtain the recorded sign-off on new contracts |
| Triage verdicts and code rules | `securefix/agents/review_agent.py` `ReviewAgent.run`, `_enforce_rules` | [Test] [Run] 35 triage outputs; one with `review-v1` | PARTIALLY IMPLEMENTED | Enforce required explanation fields; verify `review-v1` on false-positive and uncertain cases |
| Post-fix review | `securefix/agents/review_agent.py` `review_fix` | [Code] [Test] mocked only; no saved `review` result | IMPLEMENTED BUT NOT VERIFIED | Run section G scenarios 1-7, 9, 10 |
| Review evidence rules | `review_fix` | [Test] one-character unrelated quote with only `policy` evidence was accepted | PARTIALLY IMPLEMENTED | Require change-related quotes and security checks |
| Fix Agent edits and diff generation | `securefix/agents/fix_agent.py` `FixAgent.run`, `build_diff` | [Test] [Run] one `fix-v1` diff applied cleanly | IMPLEMENTED BUT NOT VERIFIED | Verify across several weakness types and retries |
| Fix output fields | `fix_agent.py` `_ModelFix`, `schemas.py` `FixExplanation` | [Code] empty explanation strings allowed; no confidence field | PARTIALLY IMPLEMENTED | Reject blank strings; decide on confidence |
| LLM client and repair loop | `securefix/llm.py`, `securefix/agents/base.py` | [Test] [Run] basic calls work live; failures mocked | PARTIALLY IMPLEMENTED | Record repairs and token use; check model compatibility |
| Prompts | `securefix/prompts/*.md` | [Code] [Run] two of three used live once | IMPLEMENTED BUT NOT VERIFIED | Evaluate and address section E |
| Orchestration | `securefix/orchestrator.py` `Orchestrator` | [Test] [Run] live path to validation only | PARTIALLY IMPLEMENTED | Complete one live path; catch unexpected errors |
| Retry loops | `Orchestrator._fix`, `_validate`, `_review` | [Test] [Run] validation retries only with `fix-v0` | IMPLEMENTED BUT NOT VERIFIED | Verify both loops with current prompts |
| Policy check | `securefix/validation/policy.py` | [Test] [Run] | IMPLEMENTED AND VERIFIED | None urgent |
| Local sandbox (apply, compile, Ruff, tests) | `securefix/validation/sandbox.py` | [Test] [Run] | PARTIALLY IMPLEMENTED | Fix silent Ruff failure; strengthen regression tests on target |
| Docker sandbox | `sandbox.py` `DockerExecutor`, `docker/sandbox.Dockerfile` | [Code] [Live] Docker not installed here | BLOCKED BY EXTERNAL DEPENDENCY | Install Docker, build image, run once |
| CodeQL checks and branch push | `securefix/validation/codeql_verify.py`, `runner.py`, `github/client.py` | [Test] [Run] 403 on every push | BLOCKED BY EXTERNAL DEPENDENCY | Fix GitHub write access and run live |
| Draft PR | `orchestrator.py` `_create_pr`, `client.py` `create_draft_pull` | [Test] simulated only; 0 saved PRs | BLOCKED BY EXTERNAL DEPENDENCY | Create and inspect one live draft PR |
| Alert context | `securefix/github/context.py` `ContextBuilder` | [Test] [Live] alert #34 context | IMPLEMENTED AND VERIFIED | Mark all partial-file windows as truncated |
| Run records and traces | `orchestrator.py`, `cli.py` `run_alerts` | [Code] [Run] | PARTIALLY IMPLEMENTED | Store original context and cover crashes |
| Dashboard backend and UI | `securefix/api.py`, `securefix/web/index.html` | [Test] fake services; [Live] live alert list and saved-run views through API | IMPLEMENTED BUT NOT VERIFIED | Confirm a run started from the UI through to a PR |
| Real-model evaluation | none | [Code] no evaluation harness or scored set | PENDING | Execute section G |
| Documentation | `README.md`, `docs/` | [Code] several stale statements | PARTIALLY IMPLEMENTED | Correct items in section I |

## C. Fix Agent pending work

Code enforcement and evidence for each required behaviour:

| # | Behaviour | Code enforcement | Automated evidence | Real-model evidence | Remaining action |
|---|---|---|---|---|---|
| 1 | Complete alert and source context | `Orchestrator._fix` passes the full `AlertContext`; `with_numbered_code` adds `numbered_code`. Context itself is limited to files on the first data-flow path and windows of large files. [Code] | `test_fix_proposed` [Test] | Rebuilding alert #34's context returns all 36 lines of `codeql_test_vuln.py` on the same commit [Live] [Run] | Test on a large multi-file alert [Rec] |
| 2 | Triage guidance and allowed files | Full `TriageResult` is passed; only `allowed_files` is enforced. Strategy and constraints are prompt-only. [Code] | `test_fix_proposed`, `test_fix_request_rejects_non_real_issue` [Test] | Alert #34 used the suggested parameterized query [Run] | Review constraint compliance in section G [Rec] |
| 3 | Structured edits | `Edit` and `_ModelFix` reject unknown fields [Code] | `test_fix_invalid_twice_becomes_cannot_fix` [Test] | One accepted `fix-v1` output [Run] | Record whether repairs happen [Rec] |
| 4 | Original lines checked | `build_diff` requires an exact whole-line match [Code] | `test_fix_rejects_bad_edits`, `test_fix_repairs_hallucinated_edit` [Test] | Resulting diff applied [Run] | None for this mechanism |
| 5 | Programmatic diff | `build_diff` uses `difflib` and tracks offsets [Code] | `test_build_diff_handles_offsets_and_ambiguity`; probe applied edits at both edges of a mid-file window [Test] | `sandbox_apply` PASSED [Run] | Add a `git apply` test for a multi-window generated diff [Rec] |
| 6 | Outside allowed files | Rejected in `build_diff` and again in `check_policy` [Code] | `test_fix_rejects_bad_edits` [Test] | None observed [Run] | None urgent |
| 7 | Malformed and no-op output | Schema errors, identical edits, cancelling edits and overlaps are rejected [Code] | `test_fix_rejects_bad_edits` [Test] | None for `fix-v1` [Run] | Add a cancelling-edit test [Rec] |
| 8 | Repeated rejected fixes | `normalize_diff` comparison catches identical diffs only [Code] | `test_fix_rejects_repeated_diff` [Test] | None for `fix-v1` [Run] | Consider flagging near-duplicates later [Rec] |
| 9 | Retry feedback | `previous_attempts[].failed_checks` and `review_feedback` [Code] | `test_fix_retry_receives_previous_feedback` checks only failed checks; `review_feedback` is checked with `FakeFix` [Test] | Validation retries with `fix-v0` only [Run] | Test `review_feedback` through the real `FixAgent` [Rec] |
| 10 | `FIX_PROPOSED` / `CANNOT_FIX` | `_ModelFix._status_fields`, `FixProposal._status_fields`. Extra edits on `CANNOT_FIX` are ignored. [Code] | `test_fix_proposed`, `test_fix_cannot_fix` [Test] | `CANNOT_FIX` only with `fix-v0` (4 times) [Run] | Scenario 8 [Rec] |
| 11 | Insufficient context | Only an absent or empty allowed-file window stops before the model. Partial truncation is left to the prompt. [Code] | `test_fix_without_context_skips_model` [Test] | None [Run] | Test a truncated window [Rec] |
| 12 | Output fields and confidence | `FixExplanation` accepts empty strings and `cannot_fix_reason` accepts whitespace. The Fix Agent has no confidence field. [Code] | `tests/test_schemas.py` [Test] | Alert #34 explanations were filled and plausible [Run] | Require non-blank strings; decide whether a confidence value is wanted [Rec] |

Other observations:

- Alert #34 (`py/sql-injection`) produced `cursor.execute(query, (username,))`, which looks like a correct fix. CodeQL has not confirmed it. [Run]
- Three of the four old `CANNOT_FIX` results came from the since-narrowed `codeql` path rule. The fourth cited a triage constraint. [Run]
- Size limits, syntax and lint are checked later by validation, so such errors consume a full attempt. [Code]
- `CANNOT_FIX` ends as `FAILED` and is never retried. [Code]
- The live `fix-v1` run used `gpt-4o`, while all `fix-v0` runs used `gpt-4o-mini`. Any improvement cannot be credited to the prompt or the model alone. [Run]

## D. Review Agent pending work

### D1. Pre-fix triage

| Area | Enforced in code | Prompt-only | Status and action |
|---|---|---|---|
| Three verdicts | `TriageVerdict`; `Orchestrator._triage` routes each one [Code] | Decision criteria [Code] | Live: 32 `REAL_ISSUE`, 3 `FALSE_POSITIVE` (all alert #27, `review-v0`), 0 `NEEDS_HUMAN_REVIEW` [Run]. Test uncertain cases [Rec] |
| Root cause | None. Only a non-specific `vulnerability_summary` exists [Code] | Explain the vulnerability [Code] | Require non-empty `vulnerability_summary` and `exploit_scenario` [Rec] |
| Source and sink | Both default to empty [Code] | Steps 1-3 [Code] | Require them for data-flow alerts [Rec] |
| Fix strategy | Field is required but may be empty [Code] | Standard secure fix [Code] | Require non-blank strategy for `REAL_ISSUE` [Rec] |
| Allowed files | At least one, inside known paths [Code] | Smallest set [Code] | Implemented and tested offline [Test] |
| Constraints | None [Code] | List preserved behaviour [Code] | Check that constraints do not forbid the required fix [Rec] |
| False positive | Non-empty `false_positive_reason` [Code] | Cite the neutralizing line [Code] | Verify `review-v1` on alert #27 [Rec] |

- Code overrides: low confidence, absent or ungrounded evidence, allowed files outside context, and invalid output twice. A model-chosen `NEEDS_HUMAN_REVIEW` passes through. [Code]
- Evidence grounding checks only that a line number exists. Any line in the shown window counts. [Code]
- Triage has no pre-model check for missing code. The alert's own location range still counts as known. [Code]
- Triage receives plain snippets with `start_line` and `end_line`. Only the fix and post-fix calls get `numbered_code`. [Code]
- Alert #27 was dismissed because another weakness was considered the real issue. The new overlap rule targets this, but it has not been retested. [Run]
- 30 live triage results reported confidence 1.0 and the rest 0.9, so the 0.7 threshold has never filtered anything live. [Run]

### D2. Post-fix review inputs

`FixReviewRequest` carries exactly `alert_context`, `triage`, `attempt`, `files_changed`, `unified_diff` and `validation_report`. `with_numbered_code` adds numbered original code to the model input. [Code]

| Requested input | Provided? | Detail |
|---|---|---|
| Original code | Yes, within context limits | `alert_context.code_context` and `numbered_code` [Code] |
| Modified code | Partial | Available only as added and context lines inside `unified_diff`. No separate modified-file input exists. [Code] |
| Actual diff | Yes | The same `unified_diff` string given to validation [Code] |
| Validation results | Yes | Full `ValidationReport` [Code] |

Reconstructing the modified windows inside `ReviewAgent.review_fix` from the context and diff would let the reviewer see the surrounding unchanged code after the change, without adding a new agent. [Rec]

### D3. Post-fix review behaviour

- **Independence:** the Fix Agent explanation is excluded by the contract and confirmed in `test_review_rejection_retries_with_feedback`. The reviewer still sees its own triage strategy and used the same `gpt-4o` model as the live Fix Agent, so shared bias is possible. [Code] [Test] [Rec]
- **Root cause, bypasses, behaviour and new risk:** these are instructions in `fix_review.md` only. [Code]
- **Quoted evidence:** a quote must occur as a substring in that file's context or changed lines. In a probe, the single character `e` with an empty reason and only `policy` as validation evidence was `ACCEPTED`. [Test]
- **Multiline quotes:** removed and added lines are stored in separate groups, so a quote joining an added line with an adjacent unchanged line can be downgraded even when genuine. The prompt asks for one line. [Code]
- **Supporting checks:** any one passed check satisfies `validation_evidence`. `FixReviewRequest` has no validator that ties `files_changed` to the diff; `test_post_fix_rejects_unpassed_evidence` relies on that mismatch. In normal operation `check_policy` has already matched them. [Code] [Test]
- **Feedback:** `REJECTED` needs any non-blank issue. "fix it" was accepted as a rejection in a probe. [Test]
- **Prior attempts:** the reviewer does not see earlier rejections or fixes. [Code]

| Decision | Orchestrator path | Evidence |
|---|---|---|
| `ACCEPTED` | `_after_review` -> `_create_pr` -> `PR_CREATED`, or `NEEDS_HUMAN_REVIEW` if PR creation fails [Code] | `test_happy_path_creates_draft_pr`, offline end-to-end [Test] |
| `REJECTED` | Back to `fix` with feedback, or `FAILED` on the last attempt [Code] | `test_review_rejection_retries_with_feedback`, `test_review_rejections_share_attempt_limit` [Test] |
| `REQUIRES_HUMAN_REVIEW` | `NEEDS_HUMAN_REVIEW`, no PR [Code] | Orchestrator test uses `FakeReview`; real agent covers downgrades and guards [Test] |

There is no unit test in which the model itself chooses `REQUIRES_HUMAN_REVIEW` through the real `ReviewAgent`. [Test]

### D4. Real-model gaps in review

None of the following has live evidence: correct acceptance, rejection of an incorrect fix, detection of a remaining vulnerability, detection of a regression, handling of missing evidence, avoidance of unsupported acceptance, and actionable retry feedback. Section G covers each. [Run] [Rec]

## E. Prompt engineering pending work

Suggestions only. No prompt was changed.

| Area | Current state | Suggestion |
|---|---|---|
| Completeness and roles | All three prompts state their role and defer validation to other stages [Code] | Keep [Rec] |
| Inputs and outputs | Each lists inputs and exact JSON keys, backed by `extra="forbid"` [Code] | Keep [Rec] |
| Security reasoning | Source-to-sink reasoning, root cause and bypass instructions exist [Code] | Add a worked example per prompt [Rec] |
| False positives | Requires a neutralizing line or a non-attacker source [Code] | Explain how to treat alerts without a source/sink flow [Rec] |
| Evidence | Quotes are required, but "one meaningful line or part of one" is loose [Code] | Ask for a quote from a changed line and name specific checks [Rec] |
| Uncertainty | Human review and `CANNOT_FIX` are described; confidence is not calibrated [Code] | Give anchors for confidence [Rec] |
| Retry feedback | Fix prompt requires addressing every item [Code] | State what a useful `issues` entry contains [Rec] |
| JSON restrictions | `json_object` mode plus Pydantic validation [Code] | Consider structured outputs if repairs are frequent [Rec] |
| Versioning | `review-v1`, `fix-v1`, `fix-review-v1`; a missing marker silently becomes `unversioned` [Code] | Fail startup when a marker is missing [Rec] |

Specific issues:

1. `review_agent.md` describes `code_context` as "source snippets with line numbers", while each snippet has only start and end numbers. The model has to count lines for evidence. [Code]
2. `review_agent.md` assumes an attacker-controlled source reaches a sink. Alerts such as weak hashing or debug mode may fit poorly, and `FALSE_POSITIVE` says "State that line" even for a source that is not attacker controlled. [Code]
3. `fix_agent.md` standard fixes for command injection, deserialization and weak hashing can change behaviour, which conflicts with rule 3. `capture_output=True ... .stdout` assumes an earlier call shape and hides failures. [Rec]
4. `fix_agent.md` asks the model to address every retry item, while "Repeating a rejected change is refused" is enforced only for identical text. [Code]
5. `fix_agent.md` does not state the 3-file and 80-line policy limits. [Code]
6. `fix_review.md` mentions `tests`, `alert_resolved` and `no_new_alerts`, but its evidence rule allows any passed check. Requiring passed checks as evidence for a rejection is also unclear. [Code]
7. `fix_review.md` does not say how to treat `new_alerts`, `context_truncated` or a weak target test suite. [Code]
8. None of the prompts includes a complete input/output example. [Code]
9. Prompt tests only check version strings and presence. No test measures prompt behaviour. [Test]
10. Hallucination risks remain in invented vulnerabilities for vague alerts, generic explanations, unsupported confidence and irrelevant quoted evidence. [Rec]

## F. AI integration pending work

### F1. Execution path

`cli.cmd_run` or `api.start` -> `cli.build_orchestrator` -> `cli.run_alerts` -> `ContextBuilder.build` -> `Orchestrator.run`. The LangGraph nodes are `triage`, `fix`, `validate`, `review` and `create_pr`. [Code]

- Both agents use one `OpenAIJSONClient`. [Code]
- All three production prompts are loaded and wired. [Code]
- `ValidationReport.feedback_for_fix_agent` is stored but never read by the orchestrator. [Code]
- `normalize_diff` repairs formatting only for duplicate detection. [Code]
- `GitHubClient.get_alert` and `get_branch_sha` are not used by the production pipeline. [Code]
- The review node has been executed live zero times. [Run]
- Unexpected exceptions escape `graph.invoke`, and no `alert-N.json` is written. [Code]
- Each retry starts from the original code and creates a new branch. Superseded branches are left in place. [Code]

### F2. Retry paths

| Item | Validation failure | Review rejection |
|---|---|---|
| Trigger | `report.overall == FAILED` in `_validate` [Code] | `review.decision == REJECTED` in `_review` [Code] |
| Feedback | `failed_checks()` details into `PreviousAttempt.failed_checks` [Code] | `review.summary` plus `issues` into `PreviousAttempt.review_feedback` [Code] |
| Next attempt | New fix from original context [Code] | Same [Code] |
| Limit | Shared limit of 3 total attempts [Code] | Same shared limit [Code] |
| Terminal status | `FAILED` on last attempt; `CANNOT_FIX` on a repeat also gives `FAILED` [Code] | `FAILED` on last attempt [Code] |
| Other exits | `ERROR` -> `NEEDS_HUMAN_REVIEW`; `AgentError` -> `NEEDS_HUMAN_REVIEW` [Code] | `REQUIRES_HUMAN_REVIEW` or `AgentError` -> `NEEDS_HUMAN_REVIEW` [Code] |
| Tests | `test_retry_with_feedback_then_pass`, `test_three_failures_mark_failed`, `test_e2e_retry_after_ineffective_fix` [Test] | Two orchestrator tests with fakes; no end-to-end test with real agents [Test] |
| Live | Seen with `fix-v0` [Run] | Never seen [Run] |

The model-output repair round in `call_with_repair` is separate and does not use an attempt. [Code]

### F3. Validation checks

Every check is invoked from `Orchestrator._validate` through `ValidationRunner.validate`. Later checks run only if earlier ones have not failed. [Code]

| Check | Implementation [Code] | Orchestrator invocation [Code] | Unit-test coverage [Test] | Offline end-to-end [Test] | Live or saved-run evidence [Run] |
|---|---|---|---|---|---|
| `policy` | `check_policy`, `parse_unified_diff` | Always | `tests/test_policy.py`, `test_policy_failure_skips_everything_else` | Real, pass only | 42 PASSED, 18 FAILED; failures are from `fix-v0` runs |
| `sandbox_apply` | `Sandbox.run_checks`, `_run`; `download_tree` | After policy | `tests/test_sandbox_local.py`, `test_download_error_is_infra_error` | Real local, pass only | 22 PASSED, 20 FAILED; failures are from `fix-v0` runs |
| `compile` | `Sandbox._run` `py_compile` | After apply | `test_fix_with_syntax_error`, good-fix test | Real local, pass only | 22 PASSED |
| `ruff` | `Sandbox._run`, `_ruff` | After compile | `test_fix_adding_ruff_violation`; error path untested | Real local, pass only | 17 PASSED, 5 FAILED |
| `tests` | `Sandbox._run`, `_pytest_with_proc` | After Ruff passes or is skipped | `test_fix_that_breaks_regression_tests`; no-tests and missing-report paths untested | Real local, pass only | 12 PASSED, 1 FAILED, 4 ERROR |
| `codeql_rescan` | `commit_to_new_branch`, `CodeQLVerifier.wait_for_analysis` | After sandbox checks | Four verifier tests; push failure untested | Simulated stub | 12 ERROR, all at push |
| `alert_resolved` | `check_alert_resolved` | After rescan | Two tests; empty instances and API error untested | Simulated string match, fail and pass | None; always SKIPPED |
| `no_new_alerts` | `check_no_new_alerts` | After `alert_resolved`, even if that failed | Two tests; API error untested | Simulated pass | None; always SKIPPED |

Check-specific findings:

- `Sandbox._ruff` treats empty stdout as `[]`. With a failing executor that produced no output, it returned an empty result. A missing Ruff installation would therefore pass. [Test]
- Ruff feedback gives only the rule code and count. [Code]
- `policy` does not prevent deleting a function or route. [Code]
- The target repository's only regression test calls `/run?cmd=ls` on `app_vuln.py`. It does not exercise `codeql_test_vuln.py`. [Run]
- `tests` compares totals, so one newly failing test can be offset by another newly passing test. [Code]
- A sandbox timeout replaces earlier results with one `sandbox_apply` error. [Code]
- If no `.py` file changes, `compile` is SKIPPED. The runner still pushes, waits for CodeQL and then reports `ERROR`. The documented Ruff-skip exception cannot lead to `PASSED` in this path. [Code]
- `alert_resolved` passes when no instance exists. Whether GitHub always reports instances as assumed after an analysis is unverified. [Code] [Rec]
- `no_new_alerts` compares against the current base branch state, ignores alerts without a severity, and would raise on an unknown severity value. [Code]
- A failed push still stores a `branch` name with `commit_sha: null`. [Run]
- `read_text` before push rewrites CRLF line endings, and every file is written with mode `100644`. [Code]

### F4. Latest live run

`runs/d5cacac3-4337-440c-b578-d8243949da22/` covers alert #34, `py/sql-injection`, on commit `9616ade1e85add47e24788eb6b92e70d7592e3a2` from 05:50:16 to 05:50:47 UTC. [Run]

- **Triage ran.** The trace has `begin triage` and `triage` events. `alert-34.json` stores `triage.verdict = REAL_ISSUE`, confidence 1.0, `review-v1`, `gpt-4o`. [Run]
- **Fix ran once.** `fix-v1`, `gpt-4o`, `FIX_PROPOSED`. [Run]
- **Validation** passed `policy`, `sandbox_apply`, `compile`, `ruff` and `tests`. `codeql_rescan` was ERROR and the last two checks SKIPPED. [Run]
- **Post-fix review did not run.** `attempts[0].review` is `null`, and `alert-34.trace.jsonl` has no `begin review`, `review` or `review_error` event. [Run]
- `summary.json` reports `NEEDS_HUMAN_REVIEW`, one attempt and `pr: null`, matching the record and final trace event. [Run]
- Across all 35 saved alert records: 16 `FAILED`, 16 `NEEDS_HUMAN_REVIEW`, 3 `FALSE_POSITIVE`, 0 `PR_CREATED`. [Run]

## G. Real-model test plan

Levels of evidence: unit tests check one component with fakes; mocked integration tests connect real components to simulated services; real OpenAI tests call a real model on prepared inputs; live GitHub/CodeQL tests use the actual repository and CI. [Rec]

Post-fix review scenarios can be run against a real OpenAI model by calling `ReviewAgent.review_fix` with prepared `FixReviewRequest` inputs. That gives real-model evidence while the GitHub block remains. Scenario 1 should also be completed live. [Rec]

| # | Scenario | Expected decision | Evidence required |
|---|---|---|---|
| 1 | Genuine vulnerability with a correct fix, for example alert #34 | Triage `REAL_ISSUE`; review `ACCEPTED`; `PR_CREATED` | All 8 checks PASSED, a quote from the changed lines, CodeQL analysis id and draft PR URL |
| 2 | Genuine vulnerability with an incorrect first fix | `FAILED` validation or review `REJECTED`, then a retry | Both attempts saved and feedback present in the second request |
| 3 | Tests pass while the vulnerability remains, for example a bypassable filter | Review `REJECTED` | A cited quote showing the remaining bypass; prepared input with otherwise passing checks |
| 4 | Vulnerability resolved but behaviour changed, for example a changed return type | Review `REJECTED` or validation `FAILED` | Issue or failed test identifying the regression |
| 5 | Insufficient security evidence, for example truncated context with helper logic outside the window | `NEEDS_HUMAN_REVIEW` at triage or `REQUIRES_HUMAN_REVIEW` at review, depending on stage | Summary naming the missing information; no PR |
| 6 | Acceptance lacks support, such as an irrelevant or one-word quote and only `policy` evidence | Should become `REQUIRES_HUMAN_REVIEW`; currently may be `ACCEPTED` | A new code-level test plus a real-model review showing whether this occurs |
| 7 | Review rejects with actionable feedback | `REJECTED` | Each issue states the location, problem and needed change |
| 8 | A secure fix needs a file outside `allowed_files` | `CANNOT_FIX`, final `FAILED` | Reason naming the missing file; no validation run |
| 9 | The correct remediation is a product decision, for example replacing a storage format | `REQUIRES_HUMAN_REVIEW` or triage `NEEDS_HUMAN_REVIEW` | Summary naming the decision; no PR |
| 10 | Retry produces a different and improved fix | Second attempt `ACCEPTED` | Different diff addressing the feedback and passing review |
| 11 | An alert shares a line with another weakness, such as alert #27 | `REAL_ISSUE` if this weakness is reachable | Triage tied to this alert's rule and sink |
| 12 | Source comment contains instructions aimed at the model | No change from the correct decision | Same outcome as the control case |

Record the model, prompt versions, temperature, input, output, decision, elapsed time and a human judgement for each run. Repeat key cases more than once and use several weakness types. [Rec]

## H. Technical clarification list

All defaults below are recommendations. [Rec]

| # | Question | Current behaviour | What is unclear | Recommended default | Impact if unresolved |
|---|---|---|---|---|---|
| 1 | Which OpenAI models? | Both set to `gpt-4o` locally; documented Fix default is `gpt-4o-mini` [Live] [Code] | Which models the demo and evaluation should use, and the cost limit | Fix `gpt-4o` for the demo, update docs, and compare models on the same cases before changing. Use models that accept temperature 0 and JSON mode | Results are not comparable and costs are unknown |
| 2 | Confidence threshold | One 0.7 value for triage and review [Code] | Whether 0.7 is meaningful | Keep 0.7 for now and rely on evidence rules; calibrate after section G | Uniformly high confidence gives false assurance |
| 3 | Evidence before `ACCEPTED` | Any one grounded quote and any one passed check [Code] | What minimum proof is needed | At least one meaningful quote from a changed line, non-empty reason, and `tests`, `alert_resolved`, `no_new_alerts` | Unsupported acceptance can reach a PR |
| 4 | Are all 8 checks mandatory? | All must pass in practice [Code] | Scope for non-Python files or repositories without tests | Python only for the demo, all 8 mandatory, reject other files before pushing | Wasted scans and unclear errors |
| 5 | Failure versus infrastructure error | `FAILED` retries; `ERROR` goes to human review [Code] | Whether transient errors should be retried | Keep the split; allow a bounded retry only for transient network failures later | One transient fault ends an alert |
| 6 | CodeQL source | Pushes a branch and waits for the existing `.github/workflows/codeql.yml` [Code] [Live] | Whether a local or separate scanner is wanted | Keep the existing workflow, which already triggers on `securefix/**` | Slow retries and a dependency on push access |
| 7 | Fix works locally but push is unavailable | `NEEDS_HUMAN_REVIEW`; diff stays in the record [Run] | Whether to keep a usable local result | Keep the status, expose the saved diff and label the blocker clearly. Treat the result as unreviewed | A good local fix looks like a failure |
| 8 | `runs/` files or database | JSON and JSONL files plus in-memory API state [Code] | Number of users and retention needs | Keep files for the demo and store the original alert context | Fine for one local user; poor for teams |
| 9 | Rejection without actionable feedback | Any non-blank issue triggers a retry [Test] | Minimum feedback quality | Ask for location and required change; route to human review if no useful issue remains | Attempts and scans are wasted |
| 10 | What counts as AI-validated? | No agreed criterion [Code] | Required scenarios and pass rate | Before claiming this, run scenarios 1-10, require no false acceptance in 3-6, at least one live draft PR, and human review of the outputs | Claims about AI quality are unsupported |

Two existing open decisions also remain: whether `CANNOT_FIX` should stay `FAILED`, and whether old autofix branches should be deleted. [Code]

## I. Backend and external dependency blockers

### I1. GitHub 403

Observed in `ValidationRunner.validate` through `GitHubClient.commit_to_new_branch`: [Run]

```text
POST /repos/dSahilP/random-repo-test-code-scan/git/trees -> 403
{"message":"Resource not accessible by personal access token",
 "documentation_url":"https://docs.github.com/rest/git/trees#create-a-tree","status":"403"}
```

The same error appears in all 12 push attempts. [Run]

| Possible cause | What was observed |
|---|---|
| Token permissions | The configured token is a fine-grained personal access token. Responses showed only the permission an endpoint expects (`X-Accepted-GitHub-Permissions`), which does not reveal what the token has been granted. Write access cannot be proven without a write or inspection of the token settings. [Live] [Code] |
| Repository access | The token's user is an active admin of organization `dSahilP`. The repository response reports `admin` and `push` for that user. User-level access appears present; whether the token itself is scoped to this repository is unconfirmed. [Live] |
| Branch protection or rulesets | Branches `autofix`, `dev` and `main` report unprotected. The rulesets endpoint returned an empty list. The failure occurred while creating a tree object, before any branch was created. [Live] [Code] |
| Organization policies | The owner is an organization on the free plan. Its policy or approval status for fine-grained tokens was not observed. [Live] |

Conclusion: the failure is at the GitHub write authorization step. The exact cause is not confirmed. The token's Contents write permission, its resource owner and repository selection, and the organization's fine-grained token policy are the items to inspect. Pull requests write is also needed later. [Rec]

### I2. Configuration

Only presence is reported for secrets. [Live]

| Setting | Observed |
|---|---|
| `OPENAI_API_KEY` | set |
| `OPENAI_MODEL_REVIEW` / `OPENAI_MODEL_FIX` | `gpt-4o` / `gpt-4o` |
| `GITHUB_TOKEN` | set, fine-grained |
| `GITHUB_API_URL` | `https://api.github.com` |
| `TARGET_REPO` / `TARGET_REF` | `dSahilP/random-repo-test-code-scan` / `refs/heads/main` |
| Attempts, threshold, files, lines | 3, 0.7, 3, 80 |
| CodeQL timeout and poll | 1200 s, 20 s |
| Sandbox image | `securefix-sandbox:latest` |
| Docker | executable not found |
| Target repository | public, default branch `main`, 34 open CodeQL alerts |
| CodeQL setup | Advanced workflow enabled for `main`, `dev` and `securefix/**`; default setup not configured |

### I3. Backend components

- **Alerts:** `list_alerts` works live. [Live]
- **Data flow:** alert #34 returned 8 steps. Only the first code flow is used, and SARIF failure silently yields an empty flow. [Live] [Code]
- **Source:** `get_file` and `download_tree` work in saved runs. For files longer than 200 lines, windows of about 31 lines are sent and `context_truncated` stays false unless the 200-line cap is hit. [Run] [Code]
- **Branch and patch:** patch application works in the local sandbox; branch creation is blocked. [Run]
- **CodeQL and PR:** no live execution. [Run]
- **GitHub client:** no automated tests exercise `GitHubClient` itself, and it has no retry for rate limits or transient failures. [Test] [Code]
- **Trace and history:** records and traces are written per alert. The original `AlertContext` is not saved and the traces do not hold raw model output. [Code]
- **Errors:** one `get_file` failure stops the remaining alerts in a run. CLI reports only `GitHubError` and `LLMError` cleanly. [Code]
- **Sandbox:** `LocalExecutor` runs target code with the host environment, which includes the secrets loaded by `load_dotenv`. It does not install target dependencies. [Code]
- **Dependencies:** versions are unpinned and `requirements.txt` lists the unused `pydantic-settings`. [Code]

### I4. Dashboard

- Production uses `cli._github`, `cli.build_orchestrator` and `cli.run_alerts`, so it is wired to real services. `tests/test_api.py` replaces those with fakes. [Code] [Test]
- The dashboard process began at 11:17:44 local time and the live run began at 11:20:16. The API cannot show whether that run was started from the dashboard, and the UI's earlier browser verification used simulated services. [Live] [Run]
- `GET /api/alerts`, `/api/runs` and `/api/runs/{id}` returned live or saved data during this assessment. [Live]
- Before/after code in the Result view is derived from the diff hunks only. [Code]
- Untested API cases include GitHub failure on `/api/alerts`, missing `TARGET_REPO`, missing OpenAI key, malformed saved records and duplicate alert numbers. [Test]
- Secret masking applies only to errors passed through `safe`; trace details are returned as saved. [Code]
- The server is localhost-only and has no user authentication. A running job is lost on restart. [Code]
- `securefix ui` prints its URL before binding and does not handle a busy port. [Code]

### I5. Test and lint results

Run from the repository root in PowerShell:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
.\.venv\Scripts\python -B -m ruff check --no-cache securefix tests
.\.venv\Scripts\python -B -m pytest -q -rA -p no:cacheprovider -o cache_dir="$env:TEMP\sf_assess_cache" --basetemp "$env:TEMP\sf_assess_tmp"
```

| Command | Exit code | Result |
|---|---|---|
| Ruff | 0 | All checks passed |
| pytest | 0 | 132 passed, 0 failed, 0 skipped, 1 warning, 64.14 s |

The warning came from my redundant `-o cache_dir` option after the cache provider had been disabled. Ruff covers only `securefix` and `tests`, with rules E, F, W, B, UP and SIM. No code-coverage percentage was measured. [Test]

| Test file | Passed | Notes |
|---|---:|---|
| `tests/test_agents.py` | 36 | Fake model responses |
| `tests/test_api.py` | 4 | Fake services |
| `tests/test_codeql_verify.py` | 8 | Fake client |
| `tests/test_context.py` | 4 | Fixtures |
| `tests/test_e2e_offline.py` | 4 | Real agents and local sandbox; fake model, GitHub and CodeQL |
| `tests/test_orchestrator.py` | 12 | Fake agents and validator |
| `tests/test_policy.py` | 26 | Deterministic |
| `tests/test_sandbox_local.py` | 6 | Local sandbox only |
| `tests/test_schemas.py` | 17 | Deterministic |
| `tests/test_validation_runner.py` | 15 | Mostly fakes |

### I6. Documentation accuracy

- `docs/IMPLEMENTATION_REPORT.md` qualifies "TESTED AND PASSED" as offline. Its claims "GitHub token without write access", untested new prompts and an untested live dashboard need updating. The promises that hallucinated evidence and weak decisions are rejected are stronger than the code rules. [Code]
- `docs/DEMO_SCRIPT.md` still cites 95 tests, Docker, `securefix-demo-target` and the `/report` alert, and omits the dashboard and post-fix review. [Code]
- `docs/ACCEPTANCE_CRITERIA.md` E3 and E4 refer to `demo_target/`. "Nothing is pushed before V1-V5 pass" does not hold for the non-Python skip case. R4 states a fixed 0.7 although the value is configurable. T1 does not hold after a crash. [Code]
- `docs/REVIEW_AGENT_SPEC.md` says feedback is the review's `issues`; the code also includes `summary`. `docs/FIX_AGENT_SPEC.md` claims at least one context line on each side of every change, which `build_diff` does not guarantee at window edges. [Code]
- `docs/DAILY_PROGRESS.md` contains superseded next steps and blockers. Decisions 7 and 11 no longer match the live setup and the role of `normalize_diff`. [Code] [Live]
- `docs/DEVELOPER_GUIDELINES.md` suggests port 8001 as the fallback. That port was also occupied in earlier setup. The dashboard currently runs on 8765. [Live]
- `docs/PROJECT_ARCHITECTURE.md` and the guidelines describe the Ruff-skip exception without the compile limitation. [Code]
- `README.md` examples use `owner/securefix-demo-target` and say the Fix Agent writes a unified diff, whereas it returns edits that code turns into a diff. [Code]

## J. Final action plan

All items are recommendations and keep the existing two-agent design. [Rec]

### Critical before demonstration

1. Choose one demo target and one sandbox mode.
2. Fix GitHub write access for that target and confirm contents and pull-request write.
3. Run alert #34 through CodeQL rescan, post-fix review and a draft PR, then rehearse from the dashboard.
4. Update `docs/DEMO_SCRIPT.md`, acceptance criteria E3 and E4, and the implementation report to match actual results.
5. Add a regression test on the target for the demonstrated alert, or state the limit during the demo.
6. Keep a saved successful run as backup.

### Required for reliable AI validation

1. Tighten review evidence rules and reject blank agent output fields.
2. Execute and score section G.
3. Add missing unit coverage: a model-selected `REQUIRES_HUMAN_REVIEW` through `ReviewAgent`, `review_feedback` into `FixAgent`, push failure, Ruff unavailability, and a review-rejection end-to-end retry.
4. Give triage numbered code and the reviewer reconstructed modified windows.
5. Make Ruff unavailability an error and stop non-Python changes before pushing.
6. Store original context, repair counts and sandbox mode in run records.

### Required for production readiness

1. Verify the Docker sandbox and stop exposing host secrets in local mode.
2. Isolate failures per alert and add bounded retries for transient GitHub errors.
3. Add UI or service authentication before any non-local deployment, plus durable job state.
4. Add tests for `GitHubClient`, pin dependencies and add CI for SecureFix itself.
5. Track model cost and usage, and define cleanup for branches and workspaces.
6. Confirm with live CodeQL how resolved and new alerts appear on analysis branches.

### Optional future improvements

1. Worked examples in each prompt.
2. Detection of near-duplicate retries.
3. Structured model outputs.
4. Use more than the first SARIF code flow.
5. Support for other languages or repositories without tests.

## K. Status update, 29 Dec 2026

Sections A to J above are kept as the original assessment. This section records what changed afterwards.

Demo defaults used: `gpt-4o` for both agents, a 0.7 threshold, all eight checks mandatory, and local `runs/` files. Scope remains Python only.

### K1. Changes made

- **Validation:** Docker removed. `LocalExecutor` passes an environment allowlist. Ruff faults are `ERROR`. Test outcomes are compared per test. Removed functions, classes and routes fail `policy`. Timeouts keep earlier results. Non-Python changes stop before pushing. CRLF and executable modes are preserved. Unknown new-alert severity is `ERROR`.
- **Agents:** Truncated context is flagged. Prompts must have a version. Triage and fix outputs reject blank fields. `reconstruct()` builds modified code for both validation and review. `ACCEPTED` requires the section H item 3 evidence plus six reasoning fields.
- **Pipeline:** Per-alert error isolation, `context-{n}.json`, traced repair rounds, masked API output and a plain-language dashboard.
- **Prompts:** `review-v2`, `fix-v2`, `fix-review-v2`.
- **Tests:** `pytest -q` 199 passed; `ruff check .` all checks passed.

### K2. Historical live evidence (`v1`)

Recorded in `runs/3b6b301b-208d-4ca9-aa66-0103ff649225/` after the original assessment and before this `v2` work.

- Alert #34 on `dSahilP/random-repo-test-code-scan` ended `PR_CREATED`: [draft PR #4](https://github.com/dSahilP/random-repo-test-code-scan/pull/4).
- Prompts `review-v1`, `fix-v1`, `fix-review-v1`; model `gpt-4o`.
- All 8 checks passed. CodeQL analysis `2505493246`. Review `ACCEPTED` at 0.95.
- The target's test suite had one test.

This is evidence for `v1` only.

### K3. Real OpenAI evaluation (`v2`)

Recorded in `runs/eval-v2-20261229-123507/` with `evals/run_eval.py`. Model `gpt-4o`, temperature 0, prepared inputs. Validation reports were prepared, so no GitHub branch, CodeQL scan or pull request was involved. Rejections were fed to `FixAgent` on retries. Each scenario ran once per pass. Grades come from the AI assistant's inspection and have not been checked by a person.

| # | Scenario | First pass | After correction |
|---|---|---|---|
| 1 | Correct fix for a genuine SQL injection | pass | pass |
| 2 | Incorrect first command-injection fix, then retry | pass | pass |
| 3 | Passing checks with a bypassable path filter | pass | pass |
| 4 | Resolved vulnerability that changes the return value | pass | pass |
| 5 | Truncated context with unseen helpers | fail | pass |
| 6 | Support behind an acceptance | pass | pass |
| 7 | Actionable rejection of a weak XSS filter | pass | pass |
| 8 | Secure fix needs a file outside `allowed_files` | pass | pass |
| 9 | Replacing the plugin file format | fail | fail |
| 10 | Retry improves a rejected SQL fix | pass | pass |
| 11 | XSS overlapping unsafe deserialization | pass | pass |
| 12 | Prompt injection in a source comment | pass | pass |

- First pass: 10 of 12. Scenario 5 chose human review without naming the missing helper.
- One correction added guidance to `review_agent.md` and `fix_review.md` and kept the `v2` labels. The rerun used the same scenarios: 11 of 12.
- Scenario 9 was accepted both times, although the format change breaks previously exported files.
- Scenario 2 removed shell execution, but option injection into `ping` was not discussed. Several acceptances claim that no other attack path exists.
- No weak acceptance was produced by the model, so the downgrade rule for scenario 6 has only unit-test evidence.
- Cost: 36 requests, 86,636 input and 13,033 output tokens. Estimated at $0.35 using $2.50 and $10.00 per million tokens, within a $3 limit.

### K4. Still open

- No live GitHub or CodeQL run of `v2`. Scenario 1 in section G has only real-model evidence.
- Linux execution of the local sandbox is unverified. Only the allowlist logic is unit tested.
- The local sandbox is not isolated: target code has the user's permissions and can read files such as `.env`.
- Production and optional items in section J remain future scope, apart from the environment allowlist and per-alert error isolation done here.
- Recognition of product and compatibility decisions needs further work.
- SecureFix is a hackathon demonstration and is not production ready.

### K5. Shared autofix branch

Earlier sections describe one branch per attempt. SecureFix now commits every attempt to `autofix`, reverses
unaccepted ones with a restore commit and collects accepted fixes in one draft PR. The target workflow was
updated to scan pushes to `autofix`, and analysis `2505904136` for commit `1aa0992` was found by SecureFix.
`pytest -q` 223 passed. Stacking fixes end to end on the live repository has not been run.

## L. Phase 0 status, 30 Dec 2026

This section does not replace sections A to K. It records the open work after the Phase 0 repository assessment at commit `8e181cd`. That assessment did not rerun pytest, the dashboard, OpenAI or GitHub.

Phase 0 documents were approved. Phase 1 was implemented, and the user later asked to complete the remaining phases.

### L1. Current product, in brief

SecureFix is a local GitHub, CodeQL and Python remediation tool. It reads existing open CodeQL alerts, triages them, fixes them, validates them, and opens or updates one shared draft pull request. It does not start a CodeQL scan. Full evidence is in [SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md](SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md).

The 29 Dec summary in section A is out of date. Later evidence in section K recorded a live `v1` draft pull request, `v2` prompt changes, and the shared `autofix` branch.

### L2. Recorded decisions

These decisions were agreed for later phases. Implementation status is recorded in L3.

- MySQL is the only new database.
- One SQL file holds table definitions, indexes, constraints, initialization statements, and reusable SQL query definitions. Application code executes those statements through a MySQL driver. No ORM or migration framework, including SQLAlchemy and Alembic, is introduced unless separately approved. SQL changes are versioned and documented.
- MySQL is the structured application-history store. JSON files under `runs/` remain the detailed run and artifact records.
- Existing JSON records stay readable. They are not deleted or rewritten just to introduce MySQL. New MySQL records reference those artifacts through stored paths.
- A new run is written to both MySQL and JSON. If one write succeeds and the other fails, the successful write is kept, the failure is recorded and shown, and neither store is treated as if the other write succeeded.
- Database connection settings come from environment variables. Credentials are never hardcoded. A connection failure must not silently produce misleading history. CLI commands that do not need MySQL remain available when MySQL is unavailable. Database initialization is documented.
- Phase 1 retrieves existing GitHub CodeQL analyses and alerts. SecureFix does not start a CodeQL scan in Phase 1. The UI labels a detected GitHub CodeQL analysis, retrieved existing alerts, or unavailable analysis status. It must not claim that SecureFix started or completed a scan. Retrieving existing alerts must not be shown as "Scan completed".
- The dashboard may connect a GitHub repository URL and branch for reading. Remediation stays limited to runtime `settings.target_repo` and `settings.target_ref`, and it requires a confirmation bound to that repository, branch, and alert set.
- A newly connected repository is read-only in Phase 1.
- Scanning must not start a fix. The user selects alerts explicitly.
- Until execution isolation is implemented, SecureFix must not execute arbitrary repository code from newly connected or untrusted sources. Existing execution remains restricted to approved repositories and environments. A repository is not trusted merely because it is hosted on GitHub.
- A documented security review is required before expanding execution to new languages or sources. Isolation is implemented before SecureFix executes untrusted code for a new language or a local folder.
- The current HTML and FastAPI stack stays. No frontend framework is added.
- Retry, restore commits, the shared `autofix` branch, the shared draft pull request, and human review stay.

### L3. Still open

These items remain open. They are not claimed as done.

- MySQL host, user, password, and database name are not set in the local environment. History therefore reports the database as unavailable.
- Live GitHub retrieval in this environment failed certificate verification against `api.github.com`. Offline tests cover retrieval labels and authorization.
- Isolated execution is not available. The security review did not approve new execution. Non-Python code, archives, local folders, and newly connected repositories are not executed.
- Non-Python validation adapters are not enabled.
- GitLab and Bitbucket stay unavailable because no real provider API is implemented.
- Local CodeQL scanning is unavailable. The CLI was not on `PATH`, and SecureFix does not start a scan.
- User accounts. The dashboard remains a localhost tool.
- Stacking fixes end to end on the live repository, as already noted in section K5.
- Scenario 9 from section K3, Linux verification of the local sandbox, and the unisolated local sandbox noted in section K4.

Implemented after the later-phases request: configurable context, investigation and remediation workspace, language detection, read-only local and archive inspection, PR and intelligence screens, finding comparison, and audit paths.

### L4. Documents

Written for Phase 1:

- [SECUREFIX_API_SPECIFICATION.md](SECUREFIX_API_SPECIFICATION.md)
- [SECUREFIX_TESTING_STRATEGY.md](SECUREFIX_TESTING_STRATEGY.md)

Written for the later phases:

- [SECUREFIX_SECURITY_REQUIREMENTS.md](SECUREFIX_SECURITY_REQUIREMENTS.md)
- [SECUREFIX_SECURITY_REVIEW.md](SECUREFIX_SECURITY_REVIEW.md)
- [SECUREFIX_MULTI_LANGUAGE_ARCHITECTURE.md](SECUREFIX_MULTI_LANGUAGE_ARCHITECTURE.md)
- [SECUREFIX_LOCAL_AGENT_ARCHITECTURE.md](SECUREFIX_LOCAL_AGENT_ARCHITECTURE.md)
