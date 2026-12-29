# Data Contract

All agent and component communication uses the Pydantic models in `securefix/schemas.py`.
They are exported as JSON Schema to `schemas/*.schema.json` (`python -m securefix.schemas`), with
one example per contract in `schemas/examples/`. Unknown fields are rejected everywhere
(`extra="forbid"`). `tests/test_schemas.py` validates the examples and fails if the exported
schemas are out of date.

| Contract | Producer | Consumer |
|---|---|---|
| `AlertContext` | `github/context.py` | Review Agent, Fix Agent, validation |
| `TriageResult` | Review Agent | Orchestrator, Fix Agent, policy check |
| `FixRequest` | Orchestrator | Fix Agent |
| `FixProposal` | Fix Agent | Validation runner |
| `ValidationReport` | Validation runner | Orchestrator, Fix Agent (on retry) |
| `FixReviewRequest` | Orchestrator | Review Agent (post-fix) |
| `FixReviewResult` | Review Agent (post-fix) | Orchestrator, Fix Agent (on retry) |
| `RemediationRecord` | Orchestrator | `runs/` audit files, demo |

## AlertContext

| Field | Type | Req | Source |
|---|---|---|---|
| `run_id` | string | yes | generated per CLI run (UUID) |
| `repo` | `owner/name` | yes | CLI `--repo` |
| `base_ref` | string | yes | alert `most_recent_instance.ref` |
| `commit_sha` | string | yes | alert `most_recent_instance.commit_sha`, or the `autofix` head when stacking on earlier fixes |
| `alert.number` | int >= 1 | yes | alert `number` |
| `alert.rule_id` | string | yes | `rule.id` |
| `alert.rule_description` | string | no | `rule.description` |
| `alert.security_severity_level` | `low/medium/high/critical` or null | no | `rule.security_severity_level` |
| `alert.cwe` | list of `CWE-n` | no | `rule.tags` matching `external/cwe/cwe-NNN` |
| `alert.message` | string | no | `most_recent_instance.message.text` |
| `alert.html_url` | string | no | `html_url` |
| `alert.location` | `{path, start_line, end_line, start_column, end_column}` | yes | `most_recent_instance.location` |
| `data_flow[]` | `{step, kind: source/step/sink, path, start_line, end_line, snippet, message}` | no | SARIF `codeFlows[0].threadFlows[0].locations` |
| `code_context[]` | `{path, start_line, end_line, content}` | no | file contents at `commit_sha` |
| `context_truncated` | bool | no | true if only part of any file is sent |

Data-flow source: the alerts API has no flow paths. `ContextBuilder` lists analyses for the alert's
ref, picks the newest one for the alert's commit, downloads it with `Accept: application/sarif+json`
and matches the result by `ruleId` + file + start line. If any step fails, `data_flow` is `[]` and
the run continues with code context only.

Size limits: files up to 200 lines are sent whole. Larger files are sent as windows of +/- 15 lines
around each alert/flow line, capped at 200 lines per file.

## TriageResult

| Field | Type | Req | Notes |
|---|---|---|---|
| `alert_number` | int | yes | set by code |
| `verdict` | `REAL_ISSUE / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW` | yes | |
| `confidence` | 0.0 - 1.0 | yes | below threshold forces `NEEDS_HUMAN_REVIEW` |
| `vulnerability_summary` | string | yes | downgrade reasons are appended here |
| `source`, `sink`, `exploit_scenario` | string | no | the agent requires an exploit scenario for `REAL_ISSUE`, and source and sink when `data_flow` exists |
| `evidence[]` | `{path, line, reason}` | no | must point into the provided code |
| `false_positive_reason` | string or null | for `FALSE_POSITIVE` | |
| `remediation_guidance` | `{strategy, allowed_files[], constraints[]}` or null | for `REAL_ISSUE` | `allowed_files` non-empty |
| `prompt_version`, `model` | string | yes | set by code |

## FixRequest

| Field | Type | Req | Notes |
|---|---|---|---|
| `alert_context` | AlertContext | yes | |
| `triage` | TriageResult | yes | must be `REAL_ISSUE` |
| `attempt` | int 1-3 | yes | |
| `previous_attempts[]` | `{attempt, unified_diff, failed_checks[{name, details}], review_feedback}` | no | filled on retries |

## FixProposal

| Field | Type | Req | Notes |
|---|---|---|---|
| `alert_number`, `attempt` | int | yes | set by code |
| `status` | `FIX_PROPOSED / CANNOT_FIX` | yes | |
| `files_changed[]` | repo-relative paths | for `FIX_PROPOSED` | must equal the files in the diff |
| `unified_diff` | string | for `FIX_PROPOSED` | `--- a/` / `+++ b/` paths, valid hunk headers |
| `explanation` | `{root_cause, change_summary, why_secure, functional_impact}` | for `FIX_PROPOSED` | |
| `cannot_fix_reason` | string or null | for `CANNOT_FIX` | |
| `prompt_version`, `model` | string | yes | set by code |

The model itself returns `{status, edits[{path, start_line, original, replacement}], explanation,
cannot_fix_reason}`. The Fix Agent validates that internal shape and converts the edits into
`files_changed` and `unified_diff`.

## ValidationReport

| Field | Type | Notes |
|---|---|---|
| `alert_number`, `attempt` | int | |
| `branch`, `commit_sha` | string or null | shared `autofix` branch and this attempt's commit, set once pushed; cleared if the push fails. An unaccepted commit is later reversed on that branch |
| `overall` | `PASSED / FAILED / ERROR` | from `compute_overall()` |
| `checks[]` | `{name, status, details, duration_s}` | always all 8 names, in order |
| `new_alerts[]` | `{number, rule_id, security_severity_level, path, line}` | from `no_new_alerts` |
| `feedback_for_fix_agent` | string | `name: details` of every `FAILED` check |

Check names: `policy`, `sandbox_apply`, `compile`, `ruff`, `tests`, `codeql_rescan`, `alert_resolved`, `no_new_alerts`.
Check status: `PASSED`, `FAILED` (the fix is wrong, retry), `ERROR` (infrastructure, no retry), `SKIPPED` (not run).

## FixReviewRequest

| Field | Type | Notes |
|---|---|---|
| `alert_context` | AlertContext | original code |
| `triage` | TriageResult | constraints for the fix |
| `attempt` | int 1-3 | |
| `files_changed[]` | list of string | must equal the files in the diff |
| `unified_diff` | string | the change as applied |
| `validation_report` | ValidationReport | deterministic evidence |

The Fix Agent's `explanation` is intentionally absent. `numbered_code` and `modified_code` are added only to
the text sent to the model.

## FixReviewResult

| Field | Type | Req | Notes |
|---|---|---|---|
| `alert_number`, `attempt` | int | yes | set by code |
| `decision` | `ACCEPTED / REJECTED / REQUIRES_HUMAN_REVIEW` | yes | |
| `confidence` | 0.0 - 1.0 | yes | below threshold forces human review |
| `summary` | string | yes | non-empty; downgrade reasons are appended |
| `code_evidence[]` | `{path, code, reason, source}` | for accept/reject | `code` must be an exact quote; optional `source` (`original / modified / diff`) is set by code |
| `reasoning` | `{vulnerability, root_cause_correction, code_change, alternative_attack_paths, functionality_preservation, validation_summary}` or null | for `ACCEPTED` | optional in the schema so older records load |
| `validation_evidence[]` | check names | for accept/reject | each must have passed; `ACCEPTED` needs `tests`, `alert_resolved`, `no_new_alerts` |
| `issues[]` | list of string | for `REJECTED` | feedback for the next attempt |
| `prompt_version`, `model` | string | yes | set by code |

## RemediationRecord

| Field | Type | Notes |
|---|---|---|
| `run_id`, `repo`, `alert_number` | | |
| `final_status` | `PR_CREATED / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW / FAILED` | |
| `status_reason` | string | human-readable reason |
| `triage` | TriageResult or null | null if the Review Agent could not run |
| `attempts[]` | `{fix_proposal, validation_report, review}` | one per Fix Agent call; `review` is optional |
| `pr` | `{url, number, draft: true}` or null | `draft` can only be `true` |
| `started_at`, `finished_at` | ISO 8601 UTC | |

Written to `runs/{run_id}/alert-{n}.json`. The `AlertContext` is saved beside it as `context-{n}.json`.
