# Review Agent Specification (Agent 1 - pre-fix triage)

## Purpose
Decide whether a CodeQL alert is a genuine vulnerability **before** any fix is written, explain it,
and give remediation guidance. The Review Agent never writes code and never reviews fixes.

## Code and prompt
- Code: `securefix/agents/review_agent.py` (`ReviewAgent.run(ctx: AlertContext) -> TriageResult`)
- Prompt: `securefix/prompts/review_agent.md` (version `review-v0`)
- Model: `OPENAI_MODEL_REVIEW` (default `gpt-4o`), temperature 0, JSON-object response format.

## Input
`AlertContext` (see `DATA_CONTRACT.md`): alert, SARIF data-flow steps, code snippets, `context_truncated`.

## Responsibilities
1. Analyze the CodeQL alert (rule, CWE, severity, location).
2. Follow the data-flow path from source to sink in the provided code.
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

## Non-goals
- No code, diffs or fix suggestions beyond the guidance text.
- No post-fix approval. Post-fix validation is deterministic (see `ACCEPTANCE_CRITERIA.md`).
- Never suggests suppression comments or disabling checks.

## Tests
`tests/test_agents.py` (Review Agent section), `tests/test_e2e_offline.py`.
