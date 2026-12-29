# Fix Agent Specification (Agent 2)

## Purpose
Turn a confirmed vulnerability (`REAL_ISSUE`) and its remediation guidance into the smallest
secure code change, as a unified diff with a structured explanation.

## Code and prompt
- Code: `securefix/agents/fix_agent.py` (`FixAgent.run(request: FixRequest) -> FixProposal`)
- Prompt: `securefix/prompts/fix_agent.md` (version `fix-v1`)
- Model: `OPENAI_MODEL_FIX` (default `gpt-4o-mini`), temperature 0, JSON-object response format.

## Input
`FixRequest`:
- `alert_context` - same `AlertContext` the Review Agent saw.
- `triage` - the `TriageResult`; must be `REAL_ISSUE` (enforced by the schema).
- `attempt` - 1, 2 or 3.
- `previous_attempts` - earlier diffs, the validation checks they failed (name + details) and any
  `review_feedback` from the post-fix review.
- `numbered_code` - the code windows with line numbers, added to the model's copy of the request.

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
| No code for any allowed file | `CANNOT_FIX` without calling the model |
| Model output is missing edits or explanation | Schema error (then repair) |
| Edit outside `allowed_files`, original lines not in the shown code, ambiguous location, overlapping or no-op edits | Rejected (then repair) |
| Same change as an earlier attempt | Rejected (then repair) |
| Hunk at the edge of a code window | `git apply -C1`: at least 1 context line on each side of every change must still match the real file |
| OpenAI unreachable after SDK retries | `AgentError`; orchestrator ends with `NEEDS_HUMAN_REVIEW` |

The model returns edits `{path, start_line, original, replacement}`. `build_diff()` finds `original`
in `code_context` and generates `files_changed` and a canonical `unified_diff` with `difflib`.
Edits can only touch lines inside the code windows the model was shown.

The Fix Agent does not decide whether its fix is valid. Its output goes straight to the
deterministic checks (policy also verifies `files_changed` matches the diff).

## Retry loop
`FAILED` validation or a `REJECTED` post-fix review sends feedback back as `previous_attempts` and
calls the Fix Agent again, up to 3 total attempts. After the 3rd failure or rejection the alert is `FAILED`. `CANNOT_FIX` ends the
alert as `FAILED` immediately (open decision, see `DAILY_PROGRESS.md`).

## Output
`FixProposal` (see `DATA_CONTRACT.md`). `alert_number`, `attempt`, `prompt_version`, `model` are filled by code.

## Tests
`tests/test_agents.py` (Fix Agent section), `tests/test_orchestrator.py`, `tests/test_e2e_offline.py`.
