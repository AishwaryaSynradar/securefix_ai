# securefix_ai

**SecureFix AI - Autonomous Secure Code Remediation for CodeQL alerts.**

SecureFix reads open CodeQL alerts from a GitHub repository and, for each alert:

1. **Review Agent (AI, pre-fix triage)** decides `REAL_ISSUE`, `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW`,
   explains the vulnerability and gives remediation guidance.
2. **Fix Agent (AI)** writes a minimal unified diff for confirmed issues, or returns `CANNOT_FIX`.
3. **Deterministic validation (no AI)**: policy check, sandbox apply, compile, Ruff, regression tests,
   CodeQL rescan, original alert resolved, no new medium-or-higher alerts.
4. **Review Agent (post-fix review)** independently judges the change and the validation evidence:
   `ACCEPTED`, `REJECTED` or `REQUIRES_HUMAN_REVIEW`.
5. Failed validation or a rejection is fed back to the Fix Agent (max 3 attempts). Success opens a
   **draft** PR. SecureFix never merges.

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

Sandbox image (needs Docker):

```powershell
docker build -t securefix-sandbox:latest -f docker/sandbox.Dockerfile docker
```

## Usage

```powershell
securefix alerts --repo owner/securefix-demo-target
securefix triage --context schemas/examples/alert_context.json
securefix run --repo owner/securefix-demo-target --alert 1 2
securefix run --repo owner/securefix-demo-target --all
securefix run --repo owner/securefix-demo-target --all --sandbox local   # dev only, no isolation
securefix ui   # dashboard for TARGET_REPO at http://127.0.0.1:8000
```

`--repo` defaults to `TARGET_REPO` from `.env`; alerts are read for `TARGET_REF` when it is set.

Results are written to `runs/{run_id}/` (`alert-{n}.json`, `alert-{n}.trace.jsonl`, `summary.json`).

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
