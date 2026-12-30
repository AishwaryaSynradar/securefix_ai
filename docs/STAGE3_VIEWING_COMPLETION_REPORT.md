# Stage 3 viewing completion report

Stage 3 viewing is complete. Connected, viewed, and AI Fix authorization stay separate. Stage 4 was not started. No MySQL schema change was made. No AI Fix was started, and no pull request was created, updated, or merged.

## What changed

- Saved-data dashboard APIs resolve an optional `repository_id` from MySQL and filter by exact repository identity plus `same_branch()`.
- `POST /api/retrievals` uses only the MySQL connected repository. A viewed `repository_id` cannot change the retrieval target.
- AI Fix confirm and start require the connected repository and branch to match `TARGET_REPO` and `TARGET_REF`. Viewing does not grant or remove that authorization.
- The dashboard header has a viewing dropdown. The viewed id is stored in `sessionStorage` as `securefix-viewed-repository`.
- Viewing, refresh, and navigation load saved data only. They do not retrieve alerts or call GitHub.

## Connected versus viewed

The connected repository is MySQL `selected_repository_id`. The viewed repository is the dropdown selection. If `sessionStorage` has no valid viewed id, the dashboard falls back to the connected repository. If the viewed id is missing or deleted, the stale value is cleared. If nothing is connected, the dashboard shows select a repository.

Saved repositories with a NULL, blank, or unknown branch cannot receive branch-specific records. Those pages show branch information unavailable.

## Isolation

Retrievals match `session.json` repository and requested branch, and MySQL agrees when a row exists. Findings come from that session's findings list. `instance_ref` is not used as session identity.

A saved run is shown only when alert files, context files, and the MySQL run row can prove one repository and one branch. Run detail and patch routes use the same ownership check. A run id alone cannot open another repository's record.

Investigation requires saved repository, `base_ref`, and associated alert ownership. Missing saved investigation returns 404 and does not call GitHub.

Pulls, languages, compare, intelligence, history, and audit use the same viewed context. Languages return a saved snapshot or language data unavailable. Pull viewing does not look up GitHub.

## Tests

The pre-implementation baseline suite was started and then aborted after about 40 seconds, so that run is not a completed baseline result. After implementation:

```
.\.venv\Scripts\python -m pytest tests/test_stage3_repository_viewing.py tests/test_api.py tests/test_phase1.py tests/test_later_phases.py tests/test_stage3_lifecycle.py tests/test_stage2_persistence.py tests/test_repositories.py tests/test_stage2_repository_screen.py tests/test_adapters.py -q --tb=short
```

118 passed.

```
.\.venv\Scripts\python -m pytest tests -q --tb=line
```

336 passed.

## Browser check

Read-only checks were done on the local dashboard. No repository was connected during the check, and the saved catalog was left unchanged.

- The viewing dropdown listed the saved repositories.
- With no connected repository and no viewed selection, Overview asked to select a repository.
- Switching the viewed repository did not change MySQL `selected_repository_id`.
- Viewing `dSahilP/random-repo-test-code-scan`, which has no saved branch, showed branch information unavailable. Counts were not shown as zero.
- Viewing `username/repository` on `main` showed that repository's empty saved state. It did not show the other repository's records.
- Alerts, History, Pull requests, Intelligence, Compare, Audit, and Languages stayed scoped to the viewed repository.
- Retrieve stayed disabled because no repository was connected.
- Refresh kept the viewing selection in the same tab. A second tab had its own empty viewing selection.
- An invalid viewed id was cleared, and the page returned to select a repository.
- Page loads requested saved-data APIs with `repository_id`. They did not start retrieval.

The live Fixes page had no selected alerts, and no repository was connected, so the informational AI Fix viewing message was not exercised in the browser. Automated tests cover that viewing does not change AI Fix authorization.

## Known limitations

- Two of the three saved repositories currently have no saved branch, so their branch-specific dashboard data stays unavailable until a branch is saved.
- `username/repository` remains a private or inaccessible GitHub repository. Viewing it does not make it a usable GitHub connection.
- Pull-request viewing no longer performs a live GitHub lookup. Human approval and merge stay unknown unless a later stage adds an explicit lookup.
- Existing saved runs without agreeing alert, context, and MySQL branch identity are excluded from viewed lists.
- The aborted pre-implementation baseline is not reported as a passing run.
