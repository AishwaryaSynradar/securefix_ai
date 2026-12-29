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
    Policy --> Sandbox["Sandbox: apply, compile, Ruff, regression tests"]
    Sandbox --> Push["Push autofix branch"]
    Push --> Rescan["Wait for CodeQL rescan"]
    Rescan --> Verify["Original alert resolved + no new medium-or-higher alerts"]
    Verify -->|all passed| Review["Review Agent (post-fix review)"]
    Review -->|ACCEPTED| PR["Create DRAFT PR"]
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
| `PR_CREATED` | All 8 checks passed and the post-fix review accepted; draft PR opened |
| `FALSE_POSITIVE` | Review Agent cited the line that neutralizes the flow |
| `NEEDS_HUMAN_REVIEW` | Uncertain triage or review, LLM unreachable, infrastructure error (Docker, GitHub API, CodeQL timeout) or PR creation error |
| `FAILED` | Fix Agent returned `CANNOT_FIX`, or validation or review turned down the last of 3 attempts |

## Rules enforced in code

- Only `REAL_ISSUE` reaches the Fix Agent (`FixRequest` rejects any other verdict).
- Validation is plain code. `compute_overall()` returns `PASSED` only if all 8 checks are `PASSED`
  (Ruff may be `SKIPPED` only when no Python file changed). A missing check is never a pass.
- `_create_pr` refuses to open a PR unless validation `PASSED` and the review is `ACCEPTED`.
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
| Validation | Policy check | `securefix/validation/policy.py` | Sahil |
| Validation | Sandbox (Docker / local) | `securefix/validation/sandbox.py`, `docker/sandbox.Dockerfile` | Sahil |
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
  docker/sandbox.Dockerfile
  demo_target/          vulnerable Flask app + tests + CodeQL workflow
  tests/                unit tests, offline end-to-end tests, fixtures
```

## Validation order

1. `policy` - allowed files, size limits, no suppression, no protected paths.
2. `sandbox_apply` - repo downloaded at the alert commit; `git apply -C1 --check` then `git apply -C1` (at least 1 matching context line on each side).
3. `compile` - `python -m py_compile` on changed Python files.
4. `ruff` - `ruff check` on changed files; fails only on violations not present at base.
5. `tests` - `pytest`; fails if fewer tests pass or more fail than at base.
6. `codeql_rescan` - commit pushed to `securefix/alert-{n}-a{attempt}-{run}`; wait for the CodeQL analysis of that commit.
7. `alert_resolved` - the original alert has no open instance on the autofix branch.
8. `no_new_alerts` - no alert open on the branch but not on base with security severity medium, high or critical.

The first check that does not pass stops the pipeline. Later checks are recorded as `SKIPPED`.

## Sandbox modes

- `docker` (default): every step runs in `securefix-sandbox:latest` with `--network none`,
  1 GB memory and 1 CPU. Only the dependency install step (`pip install -r requirements.txt --target .securefix/deps`) has network.
- `local`: same commands on the host, no isolation. For development and tests only.

## Traceability

For each run, `runs/{run_id}/` contains:
- `alert-{n}.json`: the `RemediationRecord` (triage, every fix proposal, validation report and review, PR).
- `alert-{n}.trace.jsonl`: one line per step with a timestamp, plus a `begin` line when each stage starts.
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
| `POST /api/runs` | Start a run: `{alerts: [n], sandbox: docker or local}`, requires header `X-SecureFix: 1` |
| `GET /api/runs` | Saved runs |
| `GET /api/runs/{id}` | Per-alert step progress |
| `GET /api/runs/{id}/alerts/{n}` | Full alert record |
