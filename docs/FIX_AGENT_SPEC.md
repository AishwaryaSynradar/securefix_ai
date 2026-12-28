# Fix Agent Specification (Agent 2)

## Purpose
Turn a confirmed vulnerability (`REAL_ISSUE`) and its remediation guidance into the smallest
secure code change, as a unified diff with a structured explanation.

## Code and prompt
- Code: `securefix/agents/fix_agent.py` (`FixAgent.run(request: FixRequest) -> FixProposal`)
- Prompt: `securefix/prompts/fix_agent.md` (version `fix-v0`)
- Model: `OPENAI_MODEL_FIX` (default `gpt-4o-mini`), temperature 0, JSON-object response format.

## Input
`FixRequest`:
- `alert_context` - same `AlertContext` the Review Agent saw.
- `triage` - the `TriageResult`; must be `REAL_ISSUE` (enforced by the schema).
- `attempt` - 1, 2 or 3.
- `previous_attempts` - earlier diffs and the validation checks they failed (name + details).

## Responsibilities
1. Change only files in `remediation_guidance.allowed_files`.
2. Make a minimal change; no refactoring, renaming or reformatting.
3. Keep signatures, return values, routes and behavior for valid input.
4. Respect every guidance constraint; use only existing dependencies.
5. On retry, address every failed check and do not repeat a rejected approach.
6. Return `FIX_PROPOSED` with `files_changed`, `unified_diff`, `explanation`
   (`root_cause`, `change_summary`, `why_secure`, `functional_impact`), or `CANNOT_FIX` with `cannot_fix_reason`.

## When to return CANNOT_FIX
- A secure fix needs files outside `allowed_files`.
- Code needed for a correct diff is missing from the input.
- A fix would break a listed constraint.

## Rules enforced in code
| Rule | Result |
|---|---|
| Output fails schema validation | One repair round; if still invalid, `CANNOT_FIX` with the validation error |
| `FIX_PROPOSED` without diff, files or explanation | Schema error (then repair) |
| Diff missing trailing newline | Newline added |
| OpenAI unreachable after SDK retries | `AgentError`; orchestrator ends with `NEEDS_HUMAN_REVIEW` |

The Fix Agent does not decide whether its fix is valid. Its output goes straight to the
deterministic checks (policy also verifies `files_changed` matches the diff).

## Retry loop
`FAILED` validation sends the failed checks back as `previous_attempts` and calls the Fix Agent
again, up to 3 total attempts. After the 3rd failure the alert is `FAILED`. `CANNOT_FIX` ends the
alert as `FAILED` immediately (open decision, see `DAILY_PROGRESS.md`).

## Output
`FixProposal` (see `DATA_CONTRACT.md`). `alert_number`, `attempt`, `prompt_version`, `model` are filled by code.

## Tests
`tests/test_agents.py` (Fix Agent section), `tests/test_orchestrator.py`, `tests/test_e2e_offline.py`.
