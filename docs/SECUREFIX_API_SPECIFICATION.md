# SecureFix AI: API Specification

Local dashboard API on `127.0.0.1`. Writes require header `X-SecureFix: 1`. Secrets are never returned.

This API retrieves existing GitHub CodeQL analyses and alerts. It does not start a CodeQL scan. SecureFix-requested scans are unsupported.

## Authorization

Remediation is allowed only for the runtime repository in `settings.target_repo` and the runtime branch in `settings.target_ref`. A repository connected from the dashboard is read-only unless it is that same repository and branch.

`POST /api/runs` requires a confirmation that is bound to that repository, that branch, and the exact selected alert numbers.

## Existing endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Dashboard page |
| `GET` | `/api/config` | Runtime repository, branch, attempt limit, active run, database state |
| `GET` | `/api/alerts` | Open alerts for the connected read source, with SecureFix status when known |
| `GET` | `/api/runs` | Saved JSON runs |
| `GET` | `/api/runs/{run_id}` | Per-alert progress |
| `GET` | `/api/runs/{run_id}/alerts/{number}` | Full saved alert record |

Saved records may use check statuses `PASSED`, `FAILED`, `SKIPPED`, and `ERROR`. Older records do not need MySQL fields.

## Phase 1 endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/sources` | Source types. Only an HTTPS GitHub repository URL can connect. |
| `POST` | `/api/sources/github` | Validate an HTTPS GitHub URL and branch, then connect it for reading |
| `GET` | `/api/overview` | Real counts from the latest retrieval and saved runs |
| `POST` | `/api/retrievals` | Retrieve existing analyses and alerts for the connected repository and branch |
| `GET` | `/api/retrievals/latest` | Latest retrieval session and findings |
| `GET` | `/api/history` | MySQL history, or an explicit unavailable state |
| `POST` | `/api/runs/confirm` | Create a confirmation bound to repository, branch, and alert numbers |
| `POST` | `/api/runs` | Start remediation only with a matching confirmation |

### `POST /api/sources/github`

Body: `{ "url": "https://github.com/owner/repo", "branch": "main" }`

Rejected when the URL is not HTTPS, the host is not `github.com`, or the URL has userinfo, a port, a query, a fragment, or a path other than `/owner/repo`.

The response includes repository, branch, visibility, and whether remediation is authorized. It does not include the GitHub token.

### `POST /api/retrievals`

Reads GitHub analyses and alerts. Does not modify the repository.

Alert numbers are repository-wide. Each finding stores the repository, alert number, the instance ref GitHub returned, analysis id when one was returned, and the retrieval session id.

Status is one of:

- `analysis_detected`: GitHub returned a CodeQL analysis
- `alerts_retrieved`: alerts were retrieved and no analysis was returned
- `analysis_unavailable`: analysis status could not be read

The status is never `scan_completed`. The response states that SecureFix did not start a scan.

If MySQL cannot store the session, the response includes `persistence: "incomplete"` and the local session file is kept.

### `POST /api/runs/confirm`

Body: `{ "repo": "owner/name", "ref": "refs/heads/main", "alerts": [1, 2] }`

Returns `{ "confirmation_id": "..." }` only when the repository and branch match the runtime authorization and each alert has an instance on that branch.

### `POST /api/runs`

Body: `{ "alerts": [1, 2], "repo": "owner/name", "ref": "refs/heads/main", "confirmation_id": "..." }`

Rejected when confirmation is missing, the confirmation was issued for a different repository, branch, or alert set, the repository is not `settings.target_repo`, or the branch is not `settings.target_ref`.

### `GET /api/history`

If MySQL is not configured or cannot be reached, the response is HTTP 503 with `database: "unavailable"`. It is not an empty history.

## GitHub filters

`GET /repos/{owner}/{repo}/code-scanning/alerts` accepts `ref`. Without `ref`, `most_recent_instance` is for the default branch. With `ref`, that instance is for the requested Git reference.

`GET /repos/{owner}/{repo}/code-scanning/analyses` also accepts `ref`, but it lists analysis records, not alerts.

Phase 1 shows the refs GitHub returned. It does not describe a repository-wide alert as branch-specific unless GitHub returned an instance for that ref.

## Later endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/alerts/{number}/investigation` | Saved or retrieved context, SARIF attack path, and saved reviews |
| `POST` | `/api/investigations` | Batch investigation. Does not start remediation |
| `GET` | `/api/adapters` | Language registry, tool detection, isolation, and CodeQL CLI status |
| `GET` | `/api/languages` | Languages detected from the connected repository tree |
| `POST` | `/api/local/sessions` | Short-lived local inspection after explicit folder permission |
| `POST` | `/api/local/sessions/{id}/execute` | Always refused while isolation is not approved |
| `POST` | `/api/archives/inspect` | Read-only archive inspection |
| `GET` | `/api/runs/{run_id}/alerts/{number}/patch` | Saved unified diff |
| `GET` | `/api/pulls` | AI accepted, human approved, and merged as separate states |
| `GET` | `/api/intelligence` | Counts and rates with a stated denominator |
| `GET` | `/api/compare` | Compare the two latest retrieval sessions by stable finding identity |
| `GET` | `/api/audit` | Local JSON artifact paths, plus MySQL rows when the database is available |

Investigation prefers the saved `context-{n}.json` that the agents saw. If no saved context exists, it retrieves GitHub context and stores it under the retrievals folder. Missing SARIF flow is reported as unavailable.
