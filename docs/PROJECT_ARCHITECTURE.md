# Project Architecture - SecureFix AI

SecureFix AI takes open CodeQL alerts from a GitHub repository, triages each one with an AI
Review Agent, generates a minimal fix with an AI Fix Agent, validates the fix with deterministic
(non-AI) checks, has the Review Agent independently review the result, and opens a **draft** pull
request only when every check passes and the review accepts. It never merges.

## Workflow

```mermaid
flowchart TD
    Fetch["GitHub: CodeQL alert + SARIF data flow + source"] --> Ctx[AlertContext]
    Ctx --> A1["Agent 1: Review Agent (pre-fix triage)"]
    A1 -->|FALSE_POSITIVE| FP[FALSE_POSITIVE]
    A1 -->|NEEDS_HUMAN_REVIEW| HR[NEEDS_HUMAN_REVIEW]
    A1 -->|"REAL_ISSUE + guidance"| A2["Agent 2: Fix Agent"]
    A2 -->|CANNOT_FIX| Failed[FAILED]
    A2 -->|"FIX_PROPOSED (diff)"| Policy[Policy check]
    Policy --> Sandbox["Local sandbox: apply, compile, Ruff, regression tests"]
    Sandbox --> Push["Commit to shared autofix branch"]
    Push --> Rescan["Wait for CodeQL rescan"]
    Rescan --> Verify["Original alert resolved + no new medium-or-higher alerts"]
    Verify -->|all passed| Review["Review Agent (post-fix review)"]
    Review -->|ACCEPTED| PR["Open or update shared DRAFT PR"]
    Review -->|REJECTED| Retry
    Review -->|REQUIRES_HUMAN_REVIEW| HR
    Policy -->|FAILED| Retry{"attempt less than 3?"}
    Sandbox -->|FAILED| Retry
    Verify -->|FAILED| Retry
    Retry -->|"yes, with feedback"| A2
    Retry -->|no| Failed
    Sandbox -->|ERROR| HR
    Rescan -->|ERROR| HR
```

## Final status per alert

| Status | When |
|---|---|
| `PR_CREATED` | All 8 checks passed and the post-fix review accepted; shared draft PR opened or updated |
| `FALSE_POSITIVE` | Review Agent cited the line that neutralizes the flow |
| `NEEDS_HUMAN_REVIEW` | Uncertain triage or review, LLM unreachable, infrastructure error (sandbox tools, GitHub API, CodeQL timeout), PR creation error, an unusable `autofix` branch or an unexpected error while processing the alert |
| `FAILED` | Fix Agent returned `CANNOT_FIX`, or validation or review turned down the last of 3 attempts |

## Rules enforced in code

- Only `REAL_ISSUE` reaches the Fix Agent (`FixRequest` rejects any other verdict).
- Validation is plain code. `compute_overall()` returns `PASSED` only if all 8 checks are `PASSED`
  A missing check is never a pass. Only Python changes are validated.
- `_create_pr` refuses to open a PR unless validation `PASSED` and the review is `ACCEPTED`.
- `reconstruct()` rebuilds the changed code, and the applied files must match it line by line before any push.
- `ACCEPTED` needs a grounded quote from a changed line, six reasoning fields and the `tests`, `alert_resolved` and `no_new_alerts` checks.
- Max 3 Fix Agent attempts per alert (`FixRequest.attempt` is limited to 1-3).
- Infrastructure errors (`ERROR`) do not consume an attempt; they end as `NEEDS_HUMAN_REVIEW`.
- PRs are always draft (`PullRequestInfo.draft` is the literal `True`). There is no merge call in the code.

## Components and ownership

| Track | Component | File | Owner |
|---|---|---|---|
| AI agents | Review Agent | `securefix/agents/review_agent.py`, `securefix/prompts/review_agent.md`, `securefix/prompts/fix_review.md` | Aishwarya |
| AI agents | Fix Agent | `securefix/agents/fix_agent.py`, `securefix/prompts/fix_agent.md` | Aishwarya |
| AI agents | LLM wrapper + repair loop | `securefix/llm.py`, `securefix/agents/base.py` | Aishwarya |
| Orchestration | LangGraph state machine, retry, records | `securefix/orchestrator.py` | Aishwarya |
| Contracts | Pydantic models + JSON Schema | `securefix/schemas.py`, `schemas/` | Shared |
| GitHub | REST client (alerts, SARIF, tarball, commit, PR) | `securefix/github/client.py` | Sahil |
| GitHub | AlertContext builder | `securefix/github/context.py` | Sahil |
| Validation | Policy check and code reconstruction | `securefix/validation/policy.py` | Sahil |
| Validation | Local sandbox | `securefix/validation/sandbox.py` | Sahil |
| Validation | CodeQL rescan checks | `securefix/validation/codeql_verify.py` | Sahil |
| Validation | Check ordering + overall result | `securefix/validation/runner.py` | Sahil |
| Entry point | CLI | `securefix/cli.py` | Aishwarya |
| Entry point | Dashboard and API | `securefix/api.py`, `securefix/web/index.html` | Aishwarya |
| Demo | Vulnerable target app | `demo_target/` (to be pushed as its own repo) | Sahil |

## Folder structure

```
securefix_ai/
  docs/                 architecture, agent specs, data contract, acceptance criteria, progress
  schemas/              exported *.schema.json + examples/
  securefix/
    config.py schemas.py llm.py orchestrator.py cli.py api.py
    web/                index.html
    agents/             base.py review_agent.py fix_agent.py
    prompts/            review_agent.md fix_agent.md fix_review.md
    github/             client.py context.py
    validation/         policy.py sandbox.py codeql_verify.py runner.py
  evals/run_eval.py     real OpenAI evaluation
  demo_target/          vulnerable Flask app + tests + CodeQL workflow
  tests/                unit tests, offline end-to-end tests, fixtures
```

## Validation order

1. `policy` - allowed files, size limits, no suppression, no protected paths.
2. `sandbox_apply` - repo downloaded at the alert commit; `git apply -C1 --check` then `git apply -C1` (at least 1 matching context line on each side).
3. `compile` - `python -m py_compile` on changed Python files. Afterwards `policy` is set to `FAILED` if a function, method, class or route decorator was removed.
4. `ruff` - `ruff check` on changed files; fails only on violations not present at base. Execution or output problems are `ERROR`.
5. `tests` - `pytest`; fails if any test that passed at base now fails, errors, is skipped or disappears.
6. `codeql_rescan` - fix committed to the shared `autofix` branch; wait for the CodeQL analysis of that commit and for that branch's CodeQL workflow runs to finish.
7. `alert_resolved` - the original alert has no open instance on the autofix branch.
8. `no_new_alerts` - no alert open on the branch but not on base with security severity medium, high or critical.

The first check that does not pass stops the pipeline. Later checks are recorded as `SKIPPED`. A timeout keeps
the results collected so far and marks the timed-out check `ERROR`.

## Shared autofix branch

`ValidationRunner.prepare` readies one branch, `SECUREFIX_AUTOFIX_BRANCH` (default `autofix`), before each alert.

- A branch that is only behind the base is fast-forwarded. The branch is created by the first push if missing.
- When `autofix` already holds accepted SecureFix fixes, `ContextBuilder` reads the alert and its data flow from
  the CodeQL results for that head, waiting for the analysis if needed. `main` stays the base for the PR and
  `no_new_alerts`.
- The alert goes to `NEEDS_HUMAN_REVIEW` without a push when it is already resolved on `autofix`, when `autofix`
  has diverged or holds commits SecureFix did not make or accept, or when the open PR is no longer a draft.
- Pushes only fast-forward from the commit SecureFix expected.
- Any pushed attempt that is not finally accepted and placed in the PR is reversed by a restore commit. If that
  fails, the run stops. Later runs refuse to build on a fix commit whose acceptance marker is missing from the
  PR description.
- The first accepted fix opens a draft PR. Later ones append a section and update its title.
- A candidate fix is briefly visible on `autofix` and in the open PR while it is being checked.
- After a squash merge or closing the PR without merging, delete the `autofix` branch before starting again.

## Local sandbox

`LocalExecutor` runs every check on the host with the current operating-system user's permissions. Use only
trusted repositories and install their dependencies in the SecureFix environment.

- `sandbox_env()` passes an allowlist of variables, one list for Windows and one for Linux, and drops any value
  containing a secret found in the parent environment.
- Network and filesystem access are not restricted, so target code can read `.env`.
- Windows execution is tested. Linux handling has unit tests only and is unverified in real execution.
- CRLF line endings and executable file modes are preserved when changes are pushed.

## Traceability

For each run, `runs/{run_id}/` contains:
- `alert-{n}.json`: the `RemediationRecord` (triage, every fix proposal, validation report and review, PR).
- `alert-{n}.trace.jsonl`: one line per step with a timestamp, plus a `begin` line when each stage starts and a `repair`
  line for each model repair round and an `undo` line for each reversed fix commit.
- `context-{n}.json`: the `AlertContext` the agents saw.
- `summary.json`: one line per alert, updated as each alert finishes.

Every agent output records `model` and `prompt_version`.

## Dashboard

`securefix ui` serves a local FastAPI app on `127.0.0.1`. It reuses the CLI's pipeline loop
(`run_alerts`) and allows one run at a time.

| Endpoint | Purpose |
|---|---|
| `GET /` | Dashboard page |
| `GET /api/config` | Repository, attempt limit, active run |
| `GET /api/alerts` | Open alerts with their latest status |
| `POST /api/runs` | Start a run: `{alerts: [n]}`, requires header `X-SecureFix: 1` |
| `GET /api/runs` | Saved runs |
| `GET /api/runs/{id}` | Per-alert step progress |
| `GET /api/runs/{id}/alerts/{n}` | Full alert record |

Returned records and trace details mask configured secrets. Malformed saved records are skipped.
