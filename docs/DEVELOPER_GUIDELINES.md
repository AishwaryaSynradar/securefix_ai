# Developer Guidelines

Team guide for Aishwarya and Sahil. Read this before changing code.

## 1. Setup (once)

```powershell
git clone https://github.com/AishwaryaSynradar/securefix_ai.git
cd securefix_ai
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
copy .env.example .env
```

Fill in `.env`:

| Variable | What |
|---|---|
| `OPENAI_API_KEY` | OpenAI key (needed for `triage` and `run`) |
| `GITHUB_TOKEN` | Token with contents write, pull requests write, actions read, code scanning alerts read |
| `TARGET_REPO` | Repository to scan, e.g. `dSahilP/random-repo-test-code-scan` |
| `TARGET_REF` | Branch to read alerts from, e.g. `refs/heads/main` |
| `SECUREFIX_AUTOFIX_BRANCH` | Shared branch for fixes, default `autofix` |

Never commit `.env`. It is in `.gitignore`.

Fixes are tested locally. Install the target repository's dependencies in the same venv. Target code runs with
your user's permissions, so only use trusted repositories.

## 2. How to run

```powershell
securefix alerts                                   # list open CodeQL alerts in TARGET_REPO
securefix triage --context schemas/examples/alert_context.json   # Review Agent only
securefix run --alert 1 2                          # full pipeline for alerts 1 and 2
securefix run --all                                # all open alerts (max 10)
securefix ui                                       # dashboard at http://127.0.0.1:8000
```

Results go to `runs/{run_id}/`:

- `alert-{n}.json`: full record (triage, every attempt, every check, PR link)
- `alert-{n}.trace.jsonl`: step-by-step trace
- `context-{n}.json`: the alert context the agents saw
- `summary.json`: one line per alert

### Running the dashboard in a browser

1. Fill in `.env`, including `TARGET_REPO`. The dashboard always uses that repository.
2. Activate the venv in the project folder and run `securefix ui`. If port 8000 is busy, SecureFix reports it. Pick another free port, such as `securefix ui --port 8765`.
3. Open http://127.0.0.1:8000 in your browser.
4. Search or filter the alerts and tick the ones to fix.
5. Click **Fix N alerts** to open the progress screen.
6. When an alert finishes, click **Open result** to see the before and after code, the checks and the draft PR link.
7. Stop the dashboard with `Ctrl+C` in the terminal. Keep the terminal open while a run is in progress.

Do not open `securefix/web/index.html` directly from disk. It needs the server started by `securefix ui`.
Restart the server after changing `.env` or Python code.

## 3. Project layout and ownership

| Path | What | Owner |
|---|---|---|
| `securefix/schemas.py` | JSON contracts between all steps | Both (change together) |
| `securefix/agents/` | Review Agent, Fix Agent, shared repair logic | Aishwarya |
| `securefix/prompts/` | Agent system prompts | Aishwarya |
| `securefix/orchestrator.py` | LangGraph flow, retry, records, PR body | Aishwarya |
| `securefix/github/` | GitHub API client, alert context builder | Sahil |
| `securefix/validation/` | Policy, sandbox, CodeQL checks, runner | Sahil |
| `securefix/api.py`, `securefix/web/` | Dashboard and its local API | Aishwarya |
| `securefix/cli.py`, `config.py`, `llm.py` | Entry point, settings, OpenAI client | Both |
| `demo_target/` | Vulnerable demo app | Sahil |
| `docs/` | Specs and plans | Both |
| `tests/` | Tests for everything above | Whoever changes the code |
| `evals/` | Real OpenAI evaluation, outside `pytest` | Aishwarya |

The owner reviews changes to their area.

## 4. Coding rules

### Architecture (do not break)

- **Review Agent = triage and post-fix review.** `run()` triages with `REAL_ISSUE`, `FALSE_POSITIVE` or `NEEDS_HUMAN_REVIEW`. `review_fix()` reviews a validated fix with `ACCEPTED`, `REJECTED` or `REQUIRES_HUMAN_REVIEW`. Keep their prompts and contracts separate.
- **Fix Agent = fix only.** It returns a minimal unified diff (`FIX_PROPOSED`) or `CANNOT_FIX`. It never decides whether an alert is real.
- **Diffs are built by code.** The fix model returns edits, and `build_diff()` turns them into the unified diff.
- **Dashboard and CLI share one pipeline.** Change how alerts are processed in `run_alerts()` in `securefix/cli.py`.
- **Validation is deterministic.** No AI in `securefix/validation/`.
- **Only `REAL_ISSUE` reaches the Fix Agent.**
- **Max 3 fix attempts**, then `FAILED`.
- **Infrastructure errors** (sandbox tools missing, GitHub API error, CodeQL timeout) go to `NEEDS_HUMAN_REVIEW`. They do not use up an attempt.
- **No PR unless all 8 checks pass and the review accepts.** Changes without a Python file stop before pushing.
- **Reconstruction is shared.** `reconstruct()` in `securefix/validation/policy.py` serves both validation and review.
- **Review sees code and evidence only.** Do not pass the Fix Agent's explanation to it.
- **PRs are always drafts. SecureFix never merges.** Do not add any merge call.

### Contracts

- All agent input and output uses the Pydantic models in `securefix/schemas.py` (structured JSON).
- Models use `extra="forbid"`. Do not loosen this.
- Do not add docstrings to Pydantic models, because they change the exported JSON Schema. Use `#` comments.
- After changing a model, regenerate the schemas and commit them:

  ```powershell
  python -m securefix.schemas
  ```

- Tell the other person before changing a contract.

### Prompts

- Prompts live in `securefix/prompts/*.md`.
- Each prompt must contain `<!-- prompt_version: X -->`. Bump the version whenever you change the text after a release (e.g. `review-v2` to `review-v3`). The version is saved in every record so results can be traced.

### Style

- Comment every line: a `#` comment above each statement, or a trailing comment on fields and enum values. Follow the existing files.
- In `securefix/web/index.html`, comment each style section, function and main step. Show record text with the `h()` helper so it is never treated as HTML.
- Python line length is 120 at most.
- Reuse existing code. Do not add new modules unless needed.
- Do not invent API behavior. Check the GitHub or OpenAI docs first.
- Keep security decisions explainable: every verdict, check and final status needs a reason in the record.

Before committing:

```powershell
ruff check securefix tests evals
pytest -q
```

Both must pass.

## 5. Testing

- `pytest -q` runs everything. No API keys are needed.
- `tests/conftest.py` has `FakeLLM` and helpers for writing agent tests without OpenAI.
- `test_sandbox_local.py` and `test_sandbox_parts.py` run the real local sandbox against `demo_target/`.
- `python -m evals.run_eval --max-cost 3` evaluates the prompts against OpenAI under a spending limit.
- `test_e2e_offline.py` runs the full pipeline with simulated GitHub and CodeQL.
- `test_api.py` drives the dashboard API with fakes.
- Every change needs a test, and every bug fix needs a test that reproduces the bug.

## 6. Git workflow

1. **Pull before you start:** `git pull origin main`.
2. **Use a branch** for anything bigger than a typo, e.g. `aishwarya/fix-agent-retry` or `sahil/codeql-timeout`.
3. **Commit small** with clear messages, e.g. `Fix Agent: add trailing newline to diff`.
4. **Run Ruff and pytest** before pushing.
5. **Push the branch** and open a PR to `main`. The owner of the area reviews it.
6. **Merge only after review.** Delete the branch after merging.

Rules:

- Never commit `.env`, API keys, `runs/` or `workspaces/`.
- Never force-push to `main`.
- On a merge conflict, keep both sides where possible and ask the other person if unsure.
- Line endings are LF (`.gitattributes`). Do not change this.

**GitHub Desktop:** add the existing local folder (`securefix_ai`) with *File > Add local repository*. Do not let GitHub Desktop clone the repo into a nested folder inside the project.

## 7. Decisions that need both of you

Open decisions are listed in [DAILY_PROGRESS.md](DAILY_PROGRESS.md). Do not change these on your own:

- target repository and branch
- OpenAI models and the triage confidence threshold
- policy limits (max files, max changed lines)
- the list of required checks
- anything that changes the retry limit or PR behavior
