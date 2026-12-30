# Stage 2 completion report

Stage 2 is complete. Persistence status now comes from one verification path. Overview, latest retrieval, Retrieve, and History use that result. Stage 3 has not started in this report.

## What changed

- `securefix/store.py` verifies a retrieval from the local session file, `persistence.json`, the MySQL retrieval row, and the exact finding identity set `(session_id, alert_number)`.
- Reconcile repairs MySQL first, keeps the original failure text, re-verifies, and only then updates `session.json`.
- Session and persistence files are replaced through a temporary file, a JSON read-back, and `os.replace`. A failed replace leaves the previous file in place.
- `GET /api/overview`, `GET /api/retrievals/latest`, `GET /api/history`, and `GET /api/audit` may reconcile. That behavior is documented in `docs/SECUREFIX_API_SPECIFICATION.md`.
- Public persistence values remain `complete` or `incomplete`. The original failure, reconciliation result, and current verification are separate fields.
- No schema migration was made. `sql/securefix.sql` gained read queries only.

## Verification rules

Complete requires a readable `session.json` whose `session_id` matches the folder, non-blank repository and branch values that match MySQL, a MySQL retrieval row, an exact finding identity match, a reconciled failure file when one exists, and a finished verification.

`alert_number` is accepted only as an integer greater than or equal to 1. Repository comparison strips surrounding whitespace and requires `owner/name`. Branch comparison is exact. A zero-finding retrieval can be complete. A MySQL row alone is not complete.

## Live data

The live schema matched `sql/securefix.sql`. Tables present: `sources`, `retrieval_sessions`, `findings`, `remediation_runs`, `write_failures`. `write_failures` has no timestamp column.

Eleven local retrieval sessions for `dSahilP/random-repo-test-code-scan` on `refs/heads/main` verified complete after reconcile. Six of those files had previously said `persistence: incomplete` while `persistence.json` already said `reconciled: true` and `MySQL is unavailable.` Those six now say complete, and they still keep the original failure. No original failure timestamp was stored, so the failure time is unavailable.

After a dashboard read, Overview, Retrieve, and History agreed that the latest retrieval history save is complete.

## session-001

The row was inspected and left unchanged.

- `session_id`: `session-001`
- `operation_id`: `retrieval-op-001`
- `repo`: `AishwaryaSynradar/securefix_ai`
- `requested_ref`: `main`
- `status`: `completed`
- `analysis_id`: null
- `artifact_path`: `runs/session-001/`
- `persistence_complete`: 1
- `created_at`: 2026-12-30 12:54:25
- one finding: alert 34
- no matching `write_failures` row
- related `run-001` uses the same repository, `ref_name` `main`, and the same timestamp
- `runs/session-001/`, `retrievals/session-001/`, and `runs/run-001/` are missing

Current retrieval writes UUID session ids, statuses `analysis_detected`, `alerts_retrieved`, or `analysis_unavailable`, and artifact paths under `retrievals/`. This row was not created by that path. Its origin is unresolved. History reports it incomplete because the local artifacts are missing. It is not shown as a complete retrieval.

## Unresolved issues

- `session-001` origin remains unresolved. The row was not deleted, recreated, or repaired.
- Original failure times are unavailable where neither `persistence.json` nor MySQL stored them. No timestamp column was added.
- Reconciliation locks are in-process only. The supported `securefix ui` command starts one Uvicorn process with no worker count. Other leftover dashboard processes were also listening on ports 8002, 8765, and 8777 during verification. Those processes are not covered by the in-process lock. Cross-process locking was not added.
- History still lists remediation rows such as `run-001`, `r1`, and `run`. Those rows were not rewritten.
- Live retrieval branches were all `refs/heads/main`. `session-001` stores `main`. Those are different sessions, so they were not rewritten to match each other.

## Tests and screens

- `tests/test_stage2_persistence.py`: 18 passed
- `tests/test_phase1.py` and `tests/test_later_phases.py`: included in the related run, 37 passed with the Stage 2 file
- Full suite before the extra Stage 2 cases: 274 passed
- Browser check: Overview, Retrieve, and History showed the latest retrieval as history save complete, with the original MySQL failure, reconciliation, unavailable failure time, and last verification. History showed `session-001` as history save incomplete because local retrieval artifacts are missing.

Stage 3 may start because the Stage 2 tests passed and the three screens agreed on the latest retrieval save state.
