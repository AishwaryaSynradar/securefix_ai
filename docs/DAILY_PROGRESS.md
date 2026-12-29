# Daily Progress - deadline 31 Dec 2026

## Status on 29 Dec 2026 (Day 2)

- Live run on `dSahilP/random-repo-test-code-scan` reached `codeql_rescan` with the local sandbox. Blocked by a GitHub token 403 on push.
- Added structured Fix Agent edits, post-fix review and the `securefix ui` dashboard. 132 tests passing, Ruff clean. See [IMPLEMENTATION_REPORT.md](IMPLEMENTATION_REPORT.md).

## Status on 28 Dec 2026 (Day 1)

Code for Day 1 to Day 3 is in place and tested offline: 95 tests passing, Ruff clean.
The live run (real OpenAI, real GitHub, real CodeQL, Docker) has not been done yet because
keys, the demo repo and Docker are not set up on this machine.

| Task | Owner | Status |
|---|---|---|
| Clone repo, structure, requirements, `.env.example`, `.gitignore` | Aishwarya | done |
| JSON contracts (`securefix/schemas.py`, `schemas/*.schema.json`, examples) | Shared | done, needs Sahil sign-off |
| Six docs | Aishwarya | done |
| Review Agent + Fix Agent prompts v0 | Aishwarya | done |
| Review Agent + Fix Agent code + tests | Aishwarya | done |
| LangGraph orchestrator, 3-attempt retry, run records | Aishwarya | done |
| GitHub client + AlertContext builder (SARIF data flow) | Sahil | done, untested against live API |
| Policy check, sandbox (Docker + local), Dockerfile | Sahil | done; local mode tested, Docker mode untested |
| CodeQL rescan verifier, branch push, draft PR | Sahil | done, untested against live API |
| CLI (`alerts`, `triage`, `run`) | Aishwarya | done |
| Demo target app (`demo_target/`) with tests and CodeQL workflow | Sahil | done locally, not pushed |
| Docker Desktop, GitHub token, OpenAI key | Sahil | **not done** |

## Next steps

### 29 Dec
- [ ] Sahil: create public repo `securefix-demo-target`, push `demo_target/` contents to it, wait for the first CodeQL run.
- [ ] Sahil: record the real alert numbers; confirm `/report` produces an alert (expected false-positive case).
- [ ] Sahil: confirm SARIF `codeFlows` come back from `GET /code-scanning/analyses/{id}`.
- [ ] Sahil: install Docker Desktop (WSL2), `docker build -t securefix-sandbox:latest -f docker/sandbox.Dockerfile docker`.
- [ ] Both: create `.env` with `OPENAI_API_KEY` and `GITHUB_TOKEN`.
- [ ] Aishwarya: `securefix triage --context schemas/examples/alert_context.json` with the real model; tune prompts.
- [ ] Aishwarya: run `securefix run --repo <owner>/securefix-demo-target --alert <n>` on one alert.

### 30 Dec
- [ ] Both: `securefix run --all` on the demo repo; fix bugs from the live run.
- [ ] Save `runs/` output and draft PR links for the demo.
- [ ] Optional stretch: web view of run records (only if E2E is stable).

### 31 Dec
- [ ] Demo recording following `docs/DEMO_SCRIPT.md`, README check, submission.

## Blockers

| Blocker | Impact | Fallback |
|---|---|---|
| Docker not installed | `--sandbox docker` returns `ERROR` and alerts go to human review | `--sandbox local` for the demo repo only (not isolated) |
| No GitHub token / OpenAI key | No live run | Offline tests cover the logic |
| Demo repo not created | No real CodeQL alerts | none, must be done 29 Dec morning |
| CodeQL run takes several minutes per push | Slow retries during the live demo | Pre-record the live run |

## Decisions for Sahil (current behavior in brackets)

1. Demo target: Sahil's `dSahilP/random-repo-test-code-scan` (now the `TARGET_REPO` default) or a new repo from `demo_target/`? [either works; `--repo` overrides]
2. Python only? [yes; compile and Ruff checks are Python-specific]
3. Infrastructure errors go to `NEEDS_HUMAN_REVIEW` without using an attempt? [yes]
4. `CANNOT_FIX` ends as `FAILED` immediately? [yes]
5. One new branch per attempt (`securefix/alert-{n}-a{attempt}-{run}`)? [yes, no force-push; failed branches are left for audit]
6. Policy limits: 3 files, 80 changed lines; triage threshold 0.7? [yes, configurable in `.env`]
7. Models: `gpt-4o` for triage, `gpt-4o-mini` for fixes? [yes, configurable]
8. Web UI needed for judging, or CLI + draft PRs enough? [local dashboard added with `securefix ui`]
9. Is sending source code to OpenAI acceptable? [assumed yes for the demo repo]
10. Should failed autofix branches be deleted after the run? [not deleted]
11. Diff repair: OK to repair LLM diff formatting (`normalize_diff`) and apply with `git apply -C1` (1 matching context line per side)? Added in live testing: most failed fixes were formatting, not logic. [enabled; compile, tests and CodeQL rescan still run]
12. Post-fix review contracts and the new `review` orchestrator node. [enabled; a review rejection uses one of the 3 attempts]
13. New local FastAPI layer for the dashboard. [enabled; reuses the CLI pipeline]
