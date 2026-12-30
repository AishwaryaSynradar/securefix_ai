# SecureFix AI: Current Architecture Assessment

Assessment date: 30 Dec 2026. Repository commit: `8e181cdc43836210f52c0f968deac601aa0f2fd1`.

This document records the repository as it is. It does not describe planned features as if they already exist.

Evidence labels:

- **[Code]** Source in this repository
- **[Doc]** Existing project documentation
- **[Config]** Settings, dependencies or ignored paths

This assessment did not run the test suite, the dashboard, OpenAI or GitHub. Earlier live and test results are cited from existing documents, not re-observed here.

Status labels used below:

- **Already implemented**
- **Partially implemented**
- **Not implemented**
- **Needs refactoring**
- **Requires external integration**
- **Requires architectural decision**

## 1. What the product does today

SecureFix AI is a local Python application. It reads open CodeQL alerts from one configured GitHub repository. For each selected alert it:

1. Builds context from the alert, SARIF data flow and nearby source.
2. Asks the Review Agent to triage the alert.
3. Asks the Fix Agent for a minimal change when the alert is a real issue.
4. Runs eight deterministic checks.
5. Asks the Review Agent to review a fix that passed those checks.
6. Adds an accepted fix to one shared draft pull request.

It never merges a pull request and never dismisses a CodeQL alert. Scanning is not started by SecureFix. GitHub CodeQL produces the alerts, and SecureFix reads them. [Code] [Doc]

The current workflow is:

GitHub repository, already scanned by CodeQL, then CodeQL alerts, ContextBuilder, Review Agent, Fix Agent, validation, independent review, and a shared draft pull request.

Selecting alerts in the dashboard or CLI starts remediation. There is no separate scan step. [Code]

## 2. Frontend

**Already implemented.** The dashboard is one HTML file, [securefix/web/index.html](../securefix/web/index.html). There is no React, Vue or other frontend framework. [Code]

Hash routes:

- `#/` lists open alerts and recent runs.
- `#/run/<id>` shows pipeline progress.
- `#/run/<id>/<alert>` shows one alert result.

The alert list has search, a severity filter, checkboxes, and a button that starts a run for the selected alerts. The result page shows triage text, a before-and-after code view, the eight checks, the review, and a draft pull request link. Check details and raw messages can be expanded. Progress is refreshed by polling. [Code]

The page uses real API data. It does not contain hardcoded vulnerability counts. [Code]

**Partially implemented.** The page is a working alert and run viewer. It is not a multi-page command center. It has no repository picker, scan screen, status tabs, pagination, or separate investigation and remediation screens. Selecting alerts starts remediation immediately. [Code]

Dashboard copy describes compile and CodeQL as Python and GitHub checks. [Code]

## 3. Backend and API

**Already implemented.** The backend is FastAPI in [securefix/api.py](../securefix/api.py), served by `securefix ui` on `127.0.0.1`. [Code]

| Endpoint | Purpose |
|---|---|
| `GET /` | Dashboard page |
| `GET /api/config` | Repository, ref, attempt limit, active run |
| `GET /api/alerts` | Open alerts with the latest saved status |
| `POST /api/runs` | Start a run for selected alert numbers |
| `GET /api/runs` | Saved runs |
| `GET /api/runs/{run_id}` | Per-alert step progress |
| `GET /api/runs/{run_id}/alerts/{number}` | Full alert record |

Writes require the header `X-SecureFix: 1`. Only localhost hosts are accepted. One run can be active at a time. Records returned to the page have configured secrets masked. Malformed saved records are skipped. [Code]

**Not implemented.** There is no login, user account, authorization model, rate limit, WebSocket or Server-Sent Events. Progress uses polling. [Code]

## 4. Folder structure

```
securefix/           application package
  agents/            Review Agent, Fix Agent, repair loop
  github/            GitHub client and ContextBuilder
  prompts/           review-v2, fix-v2, fix-review-v2
  validation/        policy, sandbox, CodeQL checks, runner
  web/index.html     dashboard
  api.py cli.py config.py orchestrator.py schemas.py llm.py
schemas/             exported JSON Schema and examples
tests/               offline tests
evals/run_eval.py    real-model evaluation
demo_target/         vulnerable Flask app and CodeQL workflow
docs/                architecture and status documents
runs/                ignored run records
workspaces/          ignored validation workspaces
```

There is no database folder, SQL file, local-agent package, or language-adapter package. [Code]

## 5. GitHub authentication and API

**Already implemented.** [securefix/github/client.py](../securefix/github/client.py) uses `GITHUB_TOKEN` as a bearer token against `GITHUB_API_URL`, default `https://api.github.com`. The client fails if the token is missing. [Code]

It lists open code scanning alerts, reads one alert and its instances, lists analyses, downloads SARIF, reads a file, downloads a tarball, reads branch heads, creates commits, fast-forwards a branch without forcing, compares commits, restores a branch with a new commit, and creates or updates a draft pull request. Ref updates send `force: false`. The module states that no merge endpoint is implemented. [Code]

Token permissions documented in [README.md](../README.md) are contents write, pull requests write, actions read, and code scanning alerts read. [Doc]

**Not implemented.** The repository name is `owner/name` from settings or `--repo`. There is no GitHub URL validator, repository search, branch picker, GitLab client or Bitbucket client. [Code]

## 6. CodeQL and SARIF

**Already implemented.** SecureFix does not invoke the CodeQL CLI. [securefix/github/client.py](../securefix/github/client.py) lists alerts with `tool_name=CodeQL`. [securefix/github/context.py](../securefix/github/context.py) reads SARIF `codeFlows` and matches a result by rule, path and start line. If SARIF is missing, context continues without data flow. [Code]

[securefix/validation/codeql_verify.py](../securefix/validation/codeql_verify.py) waits for an analysis of the pushed commit on the autofix ref, watches CodeQL workflow runs for that commit, then checks that the original alert is no longer open and that no new medium-or-higher alert appeared on the branch compared with the base ref. [Code]

The sample workflow [demo_target/.github/workflows/codeql.yml](../demo_target/.github/workflows/codeql.yml) analyses Python and runs on `main`, `autofix` and `securefix/**`. [Code]

**Partially implemented.** Rescan verification assumes GitHub has already run CodeQL for the pushed commit. SecureFix does not detect which languages a repository's CodeQL setup covers. [Code]

**Requires external integration.** A target repository must already have CodeQL code scanning, and the workflow must run on the autofix branch. Local CodeQL CLI availability on this machine was not checked in this assessment. [Code]

## 7. ContextBuilder

**Already implemented.** `ContextBuilder.build` in [securefix/github/context.py](../securefix/github/context.py) creates an `AlertContext`: alert fields, data-flow steps, and code windows. Defaults are 15 lines around each relevant line and at most 200 lines per file. `context_truncated` is set when a file is cut. The exact context is written to `runs/{run_id}/context-{n}.json` before the orchestrator runs. [Code]

When earlier accepted fixes are already on `autofix`, context is read from that autofix commit. `base_ref` stays the original branch. If the alert is no longer open on that autofix commit, context building fails and the alert goes to human review. [Code]

**Partially implemented.** Context does not add function definitions, call sites, imports, framework notes, dependencies, security configuration, or related tests beyond the line windows. The window sizes are constructor defaults, not settings. [Code]

## 8. Review Agent

**Already implemented.** [securefix/agents/review_agent.py](../securefix/agents/review_agent.py) has two jobs. `run` triages an `AlertContext` into `TriageResult`. `review_fix` judges a validated fix and returns `FixReviewResult`. Prompts are [securefix/prompts/review_agent.md](../securefix/prompts/review_agent.md) (`review-v2`) and [securefix/prompts/fix_review.md](../securefix/prompts/fix_review.md) (`fix-review-v2`). The model defaults to `gpt-4o`. [Code]

Code rules include: no source means human review; invalid output gets one repair round; confidence below the threshold is downgraded; cited evidence must be in the shown code; post-fix review does not run unless validation fully passed; the Fix Agent explanation is not part of `FixReviewRequest`. `ACCEPTED` requires the existing evidence and reasoning fields. The six reasoning fields are in `ReviewReasoning` in [securefix/schemas.py](../securefix/schemas.py). The review decision values are `ACCEPTED`, `REJECTED` and `REQUIRES_HUMAN_REVIEW`. [Code]

## 9. Fix Agent

**Already implemented.** [securefix/agents/fix_agent.py](../securefix/agents/fix_agent.py) accepts only a `REAL_ISSUE` triage. The model returns edits. Code builds the unified diff from the shown source. A repeated diff is rejected. Invalid output becomes `CANNOT_FIX` after one repair round. The prompt is [securefix/prompts/fix_agent.md](../securefix/prompts/fix_agent.md) (`fix-v2`). Policy limits are passed to the model. [Code]

**Needs refactoring** before other languages: the agent and its checks are written around the current Python validation path. The Fix Agent itself is not given a detected language or framework profile, because that profile does not exist. [Code]

## 10. Orchestrator

**Already implemented.** [securefix/orchestrator.py](../securefix/orchestrator.py) is a LangGraph state machine: triage, fix, validate, review, create pull request. Only `REAL_ISSUE` reaches the Fix Agent. Validation `FAILED` or review `REJECTED` retries with feedback, up to 3 attempts. Validation `ERROR` does not consume an attempt and ends as `NEEDS_HUMAN_REVIEW`. A pull request is opened or updated only after validation `PASSED` and review `ACCEPTED`. [Code]

If a pushed attempt is not accepted, the orchestrator asks the validator to undo it. If undo fails, the run stops. [Code]

## 11. Validation

**Already implemented.** [securefix/validation/runner.py](../securefix/validation/runner.py) runs these checks in order and stops at the first failure:

1. `policy` in [securefix/validation/policy.py](../securefix/validation/policy.py)
2. `sandbox_apply`
3. `compile`
4. `ruff`
5. `tests`
6. `codeql_rescan`
7. `alert_resolved`
8. `no_new_alerts`

Defaults are at most 3 files and 80 changed lines. Policy rejects deletions, suppression comments, and protected paths including `.github/`, CodeQL files, tests, `conftest.py`, `pyproject.toml`, `setup.cfg` and Ruff config. Structural checks parse Python with `ast` and fail if a function, class or route is removed. Compile uses `py_compile`. Lint uses Ruff. Tests use pytest and compare with a baseline run. [Code]

Current check statuses are `PASSED`, `FAILED`, `SKIPPED` and `ERROR`. Overall outcomes are `PASSED`, `FAILED` and `ERROR`. A missing required check is not a pass. Ruff may be `SKIPPED` only when no Python file changed. [Code]

**Needs refactoring.** After local checks, the runner refuses to push unless a changed file ends in `.py`, with the message `only Python changes can be validated`. There is no language registry or language adapter. [Code]

## 12. Retry and rollback

**Already implemented.** Maximum attempts are capped at 3 in settings and in the orchestrator. An unaccepted pushed commit is reversed by `restore_branch`, which creates a new commit with the previous tree and fast-forwards without forcing. The next attempt builds on the restored head. [Code]

If restore fails, later alerts in the same run are not processed. A later run refuses a fix commit whose acceptance marker is missing from the open pull request body. [Code]

## 13. Shared branch and draft pull request

**Already implemented.** The branch name defaults to `autofix` and is set by `SECUREFIX_AUTOFIX_BRANCH`. `ValidationRunner.prepare` fast-forwards a branch that is only behind the base, refuses a diverged branch, refuses commits SecureFix did not make or accept, and refuses an open pull request that is no longer a draft. The first accepted fix opens a draft pull request from `autofix` to the base branch. Later accepted fixes append a section and update the title. [Code]

A candidate fix is briefly visible on `autofix` while it is checked. [Doc]

## 14. Persistence

**Already implemented.** There is no database. Run output is JSON and JSON Lines under `runs/{run_id}/`: [Code]

- `alert-{n}.json`: `RemediationRecord`
- `alert-{n}.trace.jsonl`: step events
- `context-{n}.json`: the `AlertContext` sent to the agents
- `summary.json`: one line per finished alert

`runs/` and `workspaces/` are ignored by git. [Config]

**Not implemented.** MySQL, a SQL file, scan sessions, vulnerability history, and audit tables do not exist. A search of the repository found no MySQL, SQLAlchemy or Alembic usage. [Code]

## 15. Tests

**Already implemented.** Offline tests live in `tests/`. They cover schemas, agents, policy, sandbox, validation, CodeQL waiting, context, orchestrator, API, CLI, evaluation budget, and the shared autofix branch. End-to-end tests use a fake model and simulated GitHub and CodeQL. [Code]

There are 164 `def test_` functions in 14 test modules under `tests/`. Parameterized cases make the collected count higher. The last recorded full run, in [docs/SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md](SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md), was 223 passed. This assessment did not rerun pytest. [Code] [Doc]

**Not implemented.** There are no tests for source selection, language detection, SecureFix-initiated scans, MySQL, other providers, archive intake, or a local agent, because those features do not exist. [Code]

## 16. Security

**Already implemented.**

- Secrets are loaded from the environment and masked in CLI errors and API output.
- Sandbox child processes receive an environment allowlist. Values containing host secrets are dropped.
- The dashboard is localhost-only and requires a custom header for writes.
- Prompts tell the model to treat repository text as data.
- Pull request updates never force the branch and never merge.
- Diffs cannot touch protected workflow, test or lint paths.

**Partially implemented.** The allowlist does not isolate the filesystem or the network. Target code runs as the current user and can read files such as `.env`. [README.md](../README.md) and the CLI warn that only trusted repositories should be used. There is no separate prompt-injection test suite. [Code] [Doc]

**Not implemented.** Container isolation, CPU or memory limits, restricted network access, a least-privilege sandbox user, archive safety, SSRF protection, and local-agent authentication do not exist. [Code]

A GitHub-hosted repository is not treated in code as proof that its contents are safe to execute. The current execution path still runs that code locally after the user selects alerts. [Code]

## 17. Configuration and deployment

**Already implemented.** [securefix/config.py](../securefix/config.py) loads `.env`. Documented settings are in [.env.example](../.env.example): OpenAI keys and models, GitHub token and API URL, `TARGET_REPO`, `TARGET_REF`, `SECUREFIX_AUTOFIX_BRANCH`, attempt limit, confidence threshold, file and line limits, CodeQL timeout and poll interval, and runs and workspaces folders. [Code]

The package is installed with `pip install -e .`. The command is `securefix`. Runtime dependencies are listed in [requirements.txt](../requirements.txt) and [pyproject.toml](../pyproject.toml). Python 3.11 or newer is required. [Code]

**Not implemented.** There is no MySQL configuration, no multi-repository registry, and no deployment beyond the local CLI and localhost dashboard. [Code]

## 18. Python, GitHub, branch and scanner assumptions

| Assumption | Where it is fixed | Status |
|---|---|---|
| Only Python changes are pushed | [securefix/validation/runner.py](../securefix/validation/runner.py) | Already implemented, Python-only |
| Compile uses `py_compile` | [securefix/validation/sandbox.py](../securefix/validation/sandbox.py) | Already implemented |
| Lint uses Ruff | same | Already implemented |
| Tests use pytest | same | Already implemented |
| Removed definitions use Python `ast` | [securefix/validation/policy.py](../securefix/validation/policy.py) | Already implemented |
| Suppression patterns include `# nosec` and `# noqa` | same | Already implemented |
| Protected tests use Python naming | same | Already implemented |
| Alerts come from GitHub CodeQL | [securefix/github/client.py](../securefix/github/client.py) | Already implemented |
| One target repository and ref | [securefix/config.py](../securefix/config.py) | Already implemented |
| Fixes go to `autofix` | same, and the validation runner | Already implemented |
| SecureFix does not start CodeQL | validation waits for GitHub analyses | Already implemented |
| Demo workflow analyses Python | [demo_target/.github/workflows/codeql.yml](../demo_target/.github/workflows/codeql.yml) | Already implemented |

## 19. Hardcoded operational limits

These are current behavior, not proposed changes:

- Maximum 3 attempts
- Confidence threshold 0.7
- Maximum 3 changed files and 80 changed lines
- CodeQL wait 1200 seconds, poll every 20 seconds
- Context window 15 lines, 200 lines per file
- `securefix run --max-alerts` default 10
- One dashboard run at a time

## 20. Gaps against the requested platform

| Requested capability | Current status |
|---|---|
| GitHub repository remediation | Already implemented for one configured repository |
| Other Git providers | Not implemented |
| Source archive URLs | Not implemented |
| Local folder and local agent | Not implemented |
| Language detection and adapters | Not implemented |
| SecureFix-started scan with live progress | Not implemented. Existing alerts are retrieved. |
| Vulnerability center beyond the current alert list | Partially implemented |
| Richer investigation context | Partially implemented |
| Explicit fix confirmation before remediation | Not implemented. Selection starts the run. |
| Multi-language validation | Not implemented |
| PR management page | Not implemented. Pull request links appear on results. |
| Security intelligence | Not implemented |
| MySQL history | Not implemented |
| Isolated execution | Not implemented |

## 21. Items that need a decision or an external service

- **Requires architectural decision.** MySQL connection details are not in the repository. The agreed direction is MySQL as the only new database, with schema and queries in one SQL file. See [SECUREFIX_TARGET_ARCHITECTURE.md](SECUREFIX_TARGET_ARCHITECTURE.md).
- **Requires external integration.** Phase 1 can show existing GitHub CodeQL alerts and analyses. Starting a new CodeQL scan needs a scanner that SecureFix does not currently run.
- **Requires external integration.** GitLab and Bitbucket need real credentials and APIs.
- **Requires architectural decision.** Execution isolation must be designed before code from new languages or new sources is run.
- **Requires external integration.** Local CodeQL scanning needs a local CodeQL CLI, which was not verified here.

## 22. What this assessment did not change

No application code, tests, workflows or environment files were modified. Existing documents other than the pending-work file were left unchanged.
