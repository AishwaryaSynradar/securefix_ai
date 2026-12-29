# Review Agent Specification (Agent 1)

## Purpose
The Review Agent has two separate jobs, each with its own prompt and contracts:
1. **Triage:** decide whether a CodeQL alert is a genuine vulnerability before any fix is written,
   explain it, and give remediation guidance.
2. **Post-fix review:** independently judge a fix that has already passed every deterministic check.

The Review Agent never writes code.

## Code and prompt
- Code: `securefix/agents/review_agent.py` (`ReviewAgent.run(ctx: AlertContext) -> TriageResult`
  and `ReviewAgent.review_fix(request: FixReviewRequest) -> FixReviewResult`)
- Prompts: `securefix/prompts/review_agent.md` (`review-v2`), `securefix/prompts/fix_review.md` (`fix-review-v2`)
- Model: `OPENAI_MODEL_REVIEW` (default `gpt-4o`), temperature 0, JSON-object response format.

## Input
`AlertContext` (see `DATA_CONTRACT.md`): alert, SARIF data-flow steps, code snippets, `context_truncated`, plus `numbered_code` in the model's copy.

## Responsibilities
1. Analyze the CodeQL alert (rule, CWE, severity, location).
2. Follow the data-flow path from source to sink in the provided code. For alerts without a flow, judge the reported operation.
3. Look for sanitizers, allow-lists, parameterization or framework protection on the path.
4. Return a verdict:
   - `REAL_ISSUE` - untrusted data reaches the sink without an effective control.
   - `FALSE_POSITIVE` - a specific line fully neutralizes the attack, or the source is not attacker controlled.
   - `NEEDS_HUMAN_REVIEW` - anything uncertain.
5. Explain the vulnerability: summary, source, sink, exploit scenario, evidence lines.
6. For `REAL_ISSUE`, give `remediation_guidance`: `strategy`, `allowed_files`, `constraints`.

## Rules enforced in code (not only in the prompt)
| Rule | Result |
|---|---|
| No source code | `NEEDS_HUMAN_REVIEW` without calling the model |
| Blank summary, or `REAL_ISSUE` without exploit scenario or strategy (and source and sink when `data_flow` exists) | Rejected (then repair) |
| Output fails schema validation | One repair round with the validation error; if still invalid, `NEEDS_HUMAN_REVIEW` with confidence 0 |
| `REAL_ISSUE` without guidance or with empty `allowed_files` | Schema error (then repair) |
| `FALSE_POSITIVE` without `false_positive_reason` | Schema error (then repair) |
| `confidence` below `SECUREFIX_TRIAGE_CONFIDENCE_THRESHOLD` (0.7) | Downgraded to `NEEDS_HUMAN_REVIEW` |
| No evidence, or evidence line not in the provided code/data flow | Downgraded to `NEEDS_HUMAN_REVIEW` |
| `allowed_files` contains a file not in the alert context | Downgraded to `NEEDS_HUMAN_REVIEW` |
| OpenAI unreachable after SDK retries | `AgentError`; orchestrator ends with `NEEDS_HUMAN_REVIEW` |

Downgrades append `[SecureFix: downgraded from X: reason]` to `vulnerability_summary`, so the decision is traceable.

## Output
`TriageResult` (see `DATA_CONTRACT.md`). `alert_number`, `prompt_version` and `model` are filled by code.

## Routing
Only `REAL_ISSUE` goes to the Fix Agent. `FALSE_POSITIVE` and `NEEDS_HUMAN_REVIEW` end the alert.
SecureFix does not dismiss alerts in GitHub; a human does that.

## Post-fix review

Input is `FixReviewRequest`: original context, triage, attempt, files changed, the applied diff and
the validation report. The Fix Agent's explanation is not included. The model's copy adds `numbered_code`
and `modified_code`, rebuilt from the diff by `reconstruct()`.

The model checks whether the root cause is gone, whether a bypass remains, whether behaviour is
preserved, whether new risk was added, whether compatibility is a product decision, and whether the
checks support the fix. A resolved alert alone does not justify acceptance.

| Decision | Next step |
|---|---|
| `ACCEPTED` | Draft PR |
| `REJECTED` | Next Fix Agent attempt with the review's `summary` and `issues` as feedback, or `FAILED` after the last attempt |
| `REQUIRES_HUMAN_REVIEW` | `NEEDS_HUMAN_REVIEW` |

| Rule | Result |
|---|---|
| No original code, report for another attempt, validation not fully passed, diff that cannot be applied, or mismatched `files_changed` | `REQUIRES_HUMAN_REVIEW` without calling the model |
| Empty summary, or `REJECTED` without issues | Schema error (then repair) |
| Invalid output twice | `REQUIRES_HUMAN_REVIEW`, confidence 0 |
| Confidence below threshold | Downgraded to `REQUIRES_HUMAN_REVIEW` |
| No code evidence or no validation evidence, or a blank evidence reason | Repair, then downgraded |
| Quoted code not found in the original code, modified code or diff for that file | Repair, then downgraded |
| Cited check did not pass | Repair, then downgraded |
| `REJECTED` without an issue of at least four words | Repair, then downgraded |
| `ACCEPTED` with issues, without `tests`, `alert_resolved` and `no_new_alerts`, without a quote of at least eight non-space characters from a changed line, or with any blank `reasoning` field | Repair, then downgraded |
| OpenAI unreachable | `AgentError`; orchestrator ends with `NEEDS_HUMAN_REVIEW` |

Code sets `code_evidence[].source` to `original`, `modified` or `diff`. It can check that reasoning is present;
whether that reasoning is sound is judged during evaluation.

The review can only block a fix. It never runs on a fix that failed validation.

## Non-goals
- No code, diffs or fix suggestions beyond guidance and review feedback.
- Cannot override deterministic validation (see `ACCEPTANCE_CRITERIA.md`).
- Never suggests suppression comments or disabling checks.

## Tests
`tests/test_agents.py`, `tests/test_e2e_offline.py`, and the real-model scenarios in `evals/run_eval.py`.
