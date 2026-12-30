# SecureFix AI: API Specification

Local dashboard API on `127.0.0.1`. Writes require header `X-SecureFix: 1`. Secrets are never returned.

This API retrieves existing GitHub CodeQL analyses and alerts. It does not start a CodeQL scan. SecureFix-requested scans are unsupported.

## Authorization

Remediation is allowed only when the MySQL connected repository and branch exactly match the runtime repository in `settings.target_repo` and the runtime branch in `settings.target_ref`. Viewing another saved repository does not grant or remove that authorization. A repository connected from the dashboard is read-only unless it is that same repository and branch.

`POST /api/runs` requires a confirmation that is bound to that repository, that branch, and the exact selected alert numbers.

## Existing endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Dashboard page |
| `GET` | `/api/config` | Runtime repository, branch, attempt limit, active run, database state, and the persisted connected repository when MySQL is available |
| `GET` | `/api/alerts` | Saved alerts for the viewed repository and branch. Does not call GitHub |
| `GET` | `/api/runs` | Saved JSON runs for the viewed repository and branch |
| `GET` | `/api/runs/{run_id}` | Per-alert progress after viewed repository and branch ownership is proven |
| `GET` | `/api/runs/{run_id}/alerts/{number}` | Saved alert record plus a derived read-only outcome. `PR_CREATED` remains a draft pull request |

Saved records may use check statuses `PASSED`, `FAILED`, `SKIPPED`, and `ERROR`. Older records do not need MySQL fields.

## Phase 1 endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/sources` | Source types and the persisted selected repository. Requires MySQL. |
| `POST` | `/api/sources/github` | Validate an HTTPS GitHub URL and branch, save and select it in MySQL, then connect it for reading |
| `GET` | `/api/repositories` | Saved repositories and the selected repository id |
| `POST` | `/api/repositories` | Validate and save a repository. Does not select it, retrieve alerts, or start AI Fix |
| `GET` | `/api/repositories/{repository_id}` | Saved repository details and server-side AI Fix authorization |
| `PUT` | `/api/repositories/{repository_id}` | Revalidate and update the saved branch. A different `owner/repo` is rejected |
| `POST` | `/api/repositories/{repository_id}/select` | Revalidate the saved repository and branch, then persist the selection |
| `DELETE` | `/api/repositories/{repository_id}` | Remove that repository and its local records. GitHub resources are not deleted |
| `POST` | `/api/repositories/branches` | Fetch GitHub branches for an unsaved repository URL. Does not save or select |
| `GET` | `/api/repositories/{repository_id}/branches` | Fetch GitHub branches for a saved repository. Does not change the saved branch or selection |
| `POST` | `/api/repositories/{repository_id}/validate-connect` | Validate the requested branch, save it, and select that repository in one transaction |
| `GET` | `/api/overview` | Saved counts for the viewed repository and branch. Unavailable counts are not shown as zero |
| `POST` | `/api/retrievals` | Retrieve existing analyses and alerts for the MySQL connected repository and branch. A viewed `repository_id` is ignored |
| `GET` | `/api/retrievals/latest` | Latest saved retrieval session for the viewed repository and branch |
| `GET` | `/api/history` | MySQL history, or an explicit unavailable state |
| `POST` | `/api/runs/confirm` | Create a confirmation bound to repository, branch, and alert numbers |
| `POST` | `/api/runs` | Start remediation only with a matching confirmation |

### `POST /api/sources/github`

Body: `{ "url": "https://github.com/owner/repo", "branch": "main" }`

Rejected when the URL is not HTTPS, the host is not `github.com`, or the URL has userinfo, a port, a query, a fragment, or a path other than `/owner/repo`.

The response includes repository, branch, visibility, and whether remediation is authorized. It does not include the GitHub token.

`POST /api/sources/github` saves the repository and the selected repository id in MySQL. If that write fails, the request fails and the repository is not reported as connected. Authorization is calculated on the server by exact matching with `TARGET_REPO` and `TARGET_REF`. A different repository or branch stays read-only. If MySQL cannot be reached, repository management returns HTTP 503 and does not fall back to `TARGET_REPO`.

### `POST /api/retrievals`

Reads GitHub analyses and alerts. Does not modify the repository.

Alert numbers are repository-wide. Each finding stores the repository, alert number, the instance ref GitHub returned, analysis id when one was returned, and the retrieval session id.

Status is one of:

- `analysis_detected`: GitHub returned a CodeQL analysis
- `alerts_retrieved`: alerts were retrieved and no analysis was returned
- `analysis_unavailable`: analysis status could not be read

The status is never `scan_completed`. The response states that SecureFix did not start a scan.

If MySQL cannot store the session, the response includes `persistence: "incomplete"` and the local session file is kept.

Repository comparison strips surrounding whitespace and requires `owner/name`. Branch comparison is exact. `GET /api/overview`, `GET /api/retrievals/latest`, `GET /api/history`, and `GET /api/audit` may reconcile saved retrievals. Those reads use one in-process lock per session. The lock does not cover a second server process. A session is complete only after verification finishes and the session file, MySQL row, and finding identities agree.

### `POST /api/runs/confirm`

Body: `{ "repo": "owner/name", "ref": "refs/heads/main", "alerts": [1, 2] }`

Returns `{ "confirmation_id": "..." }` only when the repository and branch match the runtime authorization and each alert has an instance on that branch.

### `POST /api/runs`

Body: `{ "alerts": [1, 2], "repo": "owner/name", "ref": "refs/heads/main", "confirmation_id": "..." }`

Rejected when confirmation is missing, the confirmation was issued for a different repository, branch, or alert set, the repository is not `settings.target_repo`, or the branch is not `settings.target_ref`.

### `GET /api/history`

If MySQL is not configured or cannot be reached, the response is HTTP 503 with `database: "unavailable"`. It is not an empty history.

History does not treat a MySQL row as complete by itself. Each retrieval includes the current verification result, any original persistence failure, and the reconciliation result. A MySQL row whose local artifacts are missing stays incomplete.

## GitHub filters

`GET /repos/{owner}/{repo}/code-scanning/alerts` accepts `ref`. Without `ref`, `most_recent_instance` is for the default branch. With `ref`, that instance is for the requested Git reference.

`GET /repos/{owner}/{repo}/code-scanning/analyses` also accepts `ref`, but it lists analysis records, not alerts.

Phase 1 shows the refs GitHub returned. It does not describe a repository-wide alert as branch-specific unless GitHub returned an instance for that ref.

## Later endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/alerts/{number}/investigation` | Saved context for the viewed repository and branch. Missing ownership returns 404. Does not call GitHub |
| `POST` | `/api/investigations` | Batch investigation of saved records. Does not start remediation |
| `GET` | `/api/adapters` | Language registry, tool detection, isolation, and CodeQL CLI status |
| `GET` | `/api/languages` | Saved language snapshot for the viewed repository, or language data unavailable |
| `POST` | `/api/local/sessions` | Short-lived local inspection after explicit folder permission |
| `POST` | `/api/local/sessions/{id}/execute` | Always refused while isolation is not approved |
| `POST` | `/api/archives/inspect` | Read-only archive inspection |
| `GET` | `/api/runs/{run_id}/alerts/{number}` | Saved alert record plus a derived read-only outcome. `PR_CREATED` remains a draft pull request |
| `GET` | `/api/runs/{run_id}/alerts/{number}/patch` | Saved unified diff |
| `GET` | `/api/pulls` | Saved pull-request rows for runs whose viewed repository and branch can be proven. Viewing does not look up GitHub |
| `GET` | `/api/intelligence` | Counts and rates for the viewed repository and branch, with a stated denominator |
| `GET` | `/api/compare` | Compare the two latest verified retrieval sessions for the viewed repository and branch |
| `GET` | `/api/audit` | Local JSON artifact paths for the viewed repository and branch, plus matching MySQL rows |

Saved-data `GET` endpoints accept optional `repository_id`. If it is omitted, the backend uses the persisted connected repository. An invalid or deleted id returns 404. MySQL unavailable returns 503. There is no fallback to `TARGET_REPO`. Branch matching uses `normalize_ref()` and exact comparison. NULL, blank, or unknown branches never match.

### Connected, viewed, and authorized repositories

The connected repository is MySQL `selected_repository_id` and is used for live retrieval. The viewed repository is a dashboard selection used only for saved data. AI Fix stays bound to the connected repository and branch matching `TARGET_REPO` and `TARGET_REF`. Switching the viewed repository does not change the connected selection, start retrieval, or start AI Fix.

Investigation prefers the saved `context-{n}.json` that the agents saw. If no saved context exists, it retrieves GitHub context and stores it under the retrievals folder. Missing SARIF flow is reported as unavailable.
