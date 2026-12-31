# Stage 4 completion report

Stage 4 UX and UI consistency hardening is complete. The saved MySQL Fixing Branch stays authoritative. `TARGET_REPO` and `TARGET_REF` checks were kept. AI Fix was not started. No GitHub write, pull request, or live retrieval was performed during verification.

## TARGET_REF versus Fixing Branch finding

This was recorded before authorization code was changed.

- `require_authorized_connection()` required the connected repository and saved branch to match `TARGET_REPO` and `TARGET_REF`, then returned `TARGET_REF` as the operational branch.
- Fixes confirm and start sent `config.repo` and `config.ref`, which are `TARGET_REPO` and `TARGET_REF`.
- `repoFacts()` computed dashboard authorization from the connected repository. If the connected branch was missing, it fell back to the configured `TARGET_REF`.
- Backend card authorization was already per saved repository: `repository_authorized(row.repo, row.branch)`.

Stage 4 keeps both checks. If the saved Fixing Branch and `TARGET_REF` disagree, AI Fix stays refused. The UI and this report name both branches. The saved Fixing Branch is not rewritten to `TARGET_REF`. A missing saved branch is not treated as `TARGET_REF`.

After the change, confirm and start return the connected saved branch, still require an exact `TARGET_REPO` match, and still require the saved branch to match `TARGET_REF`.

## UX changes

- Add Repository is the primary action at the top of the Repository page.
- Cards show Fixing Branch, Connected or Not connected, Validated or Validation required, and Read-only or AI Fix authorized.
- Each card has View, Validate and Connect, Edit, and Delete.
- View changes only the viewed repository. Connect validates the saved Fixing Branch. Edit is the only dashboard action that changes that branch.
- Getting started now starts with add a repository, choose a Fixing Branch, then Validate and Connect.
- Header, Overview, Repository, Retrieve, and Fixes label Connected and Viewing separately.
- Dashboard authorization follows the connected repository and its saved Fixing Branch. Viewing another repository does not change that display.
- If the connected Fixing Branch conflicts with `TARGET_REF`, the UI names both branches and says AI Fix is not authorized.
- Empty saved data, unavailable branch data, and failed requests stay distinct.
- Languages, Intelligence, and Compare are grouped under Insights. History and Audit stay under Records.
- Confirm, edit, and delete panels use `role="dialog"` and `aria-modal="true"`. Focus moves into the dialog and returns to the opening control on cancel or Escape.
- Narrow layouts wrap the viewing controls. Page-level horizontal overflow was not present at 390px or 768px.

## Backend security

- Connect, Select, and existing-row GitHub connect refresh validation fields and do not write `sources.branch` or `sources.default_branch`.
- Validate and Connect uses the saved Fixing Branch. A missing saved branch is rejected. A request branch that differs from the saved branch is rejected.
- Edit through `PUT /api/repositories/{id}` remains the update path for the Fixing Branch.
- Retrieval stays on the connected saved branch.
- Viewing another repository does not connect it, retrieve, or change AI Fix authorization.

## Files changed

- `securefix/api.py`
- `securefix/cli.py`
- `securefix/store.py`
- `securefix/web/index.html`
- `sql/securefix.sql`
- `tests/test_repositories.py`
- `tests/test_stage2_repository_screen.py`
- `tests/test_stage3_repository_viewing.py`
- `tests/test_stage4_hardening.py`
- `docs/STAGE4_COMPLETION_REPORT.md`

`tests/test_stage3_repository_viewing.py` already had uncommitted viewing-contract assertions before Stage 4. Those assertions were kept.

## Tests

Baseline before Stage 4 edits:

```
.\.venv\Scripts\python -m pytest tests -q --tb=line
```

336 passed in 124.79s.

Targeted Stage 4 run after implementation:

```
.\.venv\Scripts\python -m pytest tests/test_stage4_hardening.py tests/test_stage2_repository_screen.py tests/test_repositories.py tests/test_stage3_repository_viewing.py tests/test_stage3_lifecycle.py tests/test_api.py tests/test_phase1.py tests/test_adapters.py -q --tb=short
```

96 passed in 19.25s.

Full suite after the final frontend contract fix:

```
.\.venv\Scripts\python -m pytest tests -q --tb=line
```

343 passed in 132.70s.

## Browser verification

Checked on `http://127.0.0.1:8071`. No AI Fix was started. No retrieval was started. No GitHub write was made.

- Saved repositories already existed, so the first-run empty catalog was not shown. Repository and Getting started both used the add, Fixing Branch, validate, and connect sequence.
- Added `octocat/Spoon-Knife` with Fixing Branch `main`. Adding did not connect it.
- Validate and Connect connected that repository as read-only, because it is not `TARGET_REPO`.
- Edit changed the saved Fixing Branch to `test-branch`. Connect no longer offers a replacement branch.
- View on `octocat/Hello-World` changed Viewing and left Connected as `octocat/Spoon-Knife`. Header authorization stayed Read-only.
- Overview for the viewed repository with no saved branch showed Branch information unavailable. Saved runs and pull requests were not shown as empty success.
- Retrieve, while viewing another repository, stayed disabled and said live retrieval uses the connected repository. Viewing the connected repository showed No retrieval yet, which is distinct from unavailable.
- Fixes showed the connected repository authorization while another repository was viewed. No alerts were selected, so the confirm dialog was not opened.
- Delete opened a confirmation dialog and Cancel closed it without deleting.
- Desktop, tablet, and narrow layouts were usable. Escape closed the mobile menu. Route changes closed the menu. Keyboard Tab moved from Skip to content to the brand link.
- Delete and Edit dialogs exposed `role="dialog"` and `aria-modal="true"`. Escape closed Edit and returned focus to the Edit button.
- A failed Fetch Branches request kept the entered URL and showed a plain-language error.

## Remaining limitations

- Two older saved repositories still have no Fixing Branch. Stage 4 does not auto-fill NULL branches.
- Existing MySQL schema was not migrated. A named validation update was added to the SQL file only.
- Cross-process locking was not added.
- Live pull-request lookup while viewing was not added.
- Fixes confirmation details for connected repository and Fixing Branch are implemented in the page, but the confirm dialog was not opened in the browser because retrieval and AI Fix were out of scope for this verification.
- Browser verification left `octocat/Spoon-Knife` connected with Fixing Branch `test-branch`.
- `username/repository` remains a private saved row and was not connected.
