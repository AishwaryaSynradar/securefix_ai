# SecureFix AI: Testing Strategy

Existing tests stay. New tests cover the command-center behavior and the later phases. Tests do not call a real model.

## Existing suite

Run from the repository root:

```powershell
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python -m ruff check securefix tests
```

Dashboard and CLI must still load saved `runs/{run_id}/summary.json` and `alert-{n}.json` files, including check statuses `PASSED`, `FAILED`, `SKIPPED`, and `ERROR`.

## Phase 1 tests

Offline tests use fake GitHub responses and a fake database or a deliberately unavailable database.

Cover:

- HTTPS GitHub URL validation, unexpected hosts, and unexpected URL components
- Redirects that would leave the configured GitHub API host
- Absence of tokens and database passwords in API responses
- Unavailable source types
- Retrieval labels, including no "Scan completed" text and no claim that SecureFix started a scan
- Finding references for repository, alert, associated ref, analysis, and retrieval session
- Alert and analysis `ref` handling that does not treat repository-wide alerts as branch-specific without a matching instance
- No remediation when alerts are only selected
- Backend rejection for a repository or branch other than runtime `settings.target_repo` and `settings.target_ref`
- Backend rejection when confirmation is missing or reused for a different repository, branch, or alert set
- MySQL unavailable history, local persistence-failure files, and idempotent reconciliation
- Dual-write failure shown as incomplete
- Loading of existing-format run JSON

`POST /api/runs` now requires confirmation. Tests that start a dashboard run must confirm first. That request change does not rewrite saved run files.

## Live checks

When GitHub credentials are present, the dashboard can retrieve alerts for the configured repository. That check is separate from the offline suite.

MySQL live checks run only when `MYSQL_HOST`, `MYSQL_USER`, and `MYSQL_DATABASE` are set and the server accepts the connection. If they are not set, history must report the database as unavailable, and GitHub retrieval plus CLI commands that do not need MySQL must still work.

## Browser check

With `securefix ui` running:

1. Open the overview, repository, retrieval, vulnerability, and history screens.
2. Connect the configured GitHub repository and retrieve existing alerts and analyses.
3. Confirm the retrieval label does not say the scan completed.
4. Select alerts and confirm a fix does not start until confirmation.
5. Connect a different readable repository, if one is available, and confirm remediation is refused.
6. Open investigation, the remediation workspace, languages, pull requests, intelligence, compare, audit, and history.
7. Confirm local inspection and archive inspection do not execute code.

## Later-phase tests

`tests/test_later_phases.py` covers saved investigation context, batch investigation without remediation, missing mandatory checks, language detection, blocked new execution, archive URL and traversal rejection, local session permission, finding identity, intelligence denominators, and separate pull-request states.
