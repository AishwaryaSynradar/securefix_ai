# securefix_ai

**SecureFix AI - Autonomous Secure Code Remediation for CodeQL alerts.**

SecureFix reads open CodeQL alerts from a GitHub repository and, for each alert:

1. **Review Agent (AI, pre-fix triage)** decides `REAL_ISSUE`, `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW`,
   explains the vulnerability and gives remediation guidance.
2. **Fix Agent (AI)** proposes minimal edits for confirmed issues, which SecureFix turns into a unified diff,
   or returns `CANNOT_FIX`.
3. **Deterministic validation (no AI)**: policy check, sandbox apply, compile, Ruff, regression tests,
   CodeQL rescan, original alert resolved, no new medium-or-higher alerts.
4. **Review Agent (post-fix review)** independently judges the change and the validation evidence:
   `ACCEPTED`, `REJECTED` or `REQUIRES_HUMAN_REVIEW`.
5. Failed validation or a rejection is fed back to the Fix Agent (max 3 attempts). Success adds the fix to
   one shared **draft** PR. SecureFix never merges.

This is a demonstration project. Automated fixes cover Python, PHP, JavaScript, HTML, and CSS on the approved GitHub repository. The only source is an HTTPS GitHub repository URL.

See [docs/PROJECT_ARCHITECTURE.md](docs/PROJECT_ARCHITECTURE.md) for the full design.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
copy .env.example .env   # then fill OPENAI_API_KEY and GITHUB_TOKEN
```

GitHub token permissions: contents write, pull requests write, actions read, code scanning alerts read.

MySQL is optional for alert retrieval and the existing CLI commands. History screens need it. Create a database, set `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DATABASE` in `.env`, then apply the SQL file:

```powershell
mysql -h $env:MYSQL_HOST -u $env:MYSQL_USER -p $env:MYSQL_DATABASE < sql/securefix.sql
```

If MySQL is not configured or cannot be reached, history reports that the database is unavailable.

## Where fixes are tested

Fixes are applied and tested on this computer by `LocalExecutor`. Once the local checks pass, SecureFix
commits them to the shared `autofix` branch and GitHub runs CodeQL on that commit.

- Target code runs with your current operating-system user's permissions. Use only trusted repositories.
- Install the target repository's dependencies in the SecureFix environment first.
- Child processes receive only an allowlist of environment variables, so API keys and tokens are not
  inherited. Target code can still read files on disk, including `.env`.
- Local execution was tested on Windows. Linux handling is covered by unit tests only and is unverified.

## Shared autofix branch

Every attempt is committed to one branch, `autofix` (`SECUREFIX_AUTOFIX_BRANCH`). The target repository's
CodeQL workflow must run on pushes to that branch.

- Accepted fixes are stacked, so each later fix builds on the earlier ones.
- All accepted fixes share one open draft PR into the base branch.
- An attempt that is not accepted is reversed by a new commit that restores the previous contents.
  SecureFix never force-pushes.
- While a candidate fix is being checked, it is briefly visible on `autofix` and in the open PR.

## Usage

```powershell
securefix alerts
securefix triage --context schemas/examples/alert_context.json
securefix run --alert 34
securefix run --repo owner/name --all
securefix ui                 # dashboard for TARGET_REPO at http://127.0.0.1:8000
securefix ui --port 8765     # if that port is busy
```

`--repo` defaults to `TARGET_REPO` from `.env`; alerts are read for `TARGET_REF` when it is set.

Results are written to `runs/{run_id}/` (`alert-{n}.json`, `alert-{n}.trace.jsonl`, `context-{n}.json`,
`summary.json`).

## Demo target

`demo_target/` is an intentionally vulnerable Flask app with tests and a CodeQL workflow.
Push it as its own public repository (for example `securefix-demo-target`); see
[demo_target/README.md](demo_target/README.md).

## Tests

```powershell
pytest
```

No API keys are needed. The suite includes a real local sandbox run against `demo_target/`
and offline end-to-end runs with simulated GitHub and CodeQL.

A separate real-model evaluation calls OpenAI on prepared inputs and writes to `runs/eval-v2-<timestamp>/`:

```powershell
python -m evals.run_eval --max-cost 3
```

## Docs

- [Developer guidelines](docs/DEVELOPER_GUIDELINES.md) (start here)
- [Project architecture](docs/PROJECT_ARCHITECTURE.md)
- [Review Agent spec](docs/REVIEW_AGENT_SPEC.md)
- [Fix Agent spec](docs/FIX_AGENT_SPEC.md)
- [Data contract](docs/DATA_CONTRACT.md)
- [Acceptance criteria](docs/ACCEPTANCE_CRITERIA.md)
- [Daily progress](docs/DAILY_PROGRESS.md)
- [Demo script](docs/DEMO_SCRIPT.md)
- [Implementation report](docs/IMPLEMENTATION_REPORT.md)
- [Pending work and status update](docs/SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md)
