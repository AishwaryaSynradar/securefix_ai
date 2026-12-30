# SecureFix AI: Target Architecture

This document describes the intended platform. None of the new capabilities below are implemented yet. The current system is described in [SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md](SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md).

## 1. Purpose

SecureFix AI should let a user choose a source, see real findings, investigate them, and start remediation only for alerts the user selects. Scanning must not change code. Accepted GitHub fixes continue to land on the shared `autofix` branch and one shared draft pull request. A person still reviews and merges. SecureFix never merges and never dismisses an alert.

Unsupported languages, missing tools, and incomplete validation go to human review. They are not marked as passed.

## 2. What stays

These behaviors are preserved:

- Review Agent triage and independent post-fix review
- Fix Agent edits, with code building the unified diff
- Eight validation stages, fail-fast order, and at most 3 attempts
- Restore commits for unaccepted pushes, with no force-push
- Shared `autofix` branch and shared draft pull request for GitHub
- Human review before any merge
- Existing CLI commands `alerts`, `triage`, `run` and `ui`
- Existing JSON run files under `runs/`

The current HTML dashboard and FastAPI service stay. No new frontend framework is added. New screens extend [securefix/web/index.html](../securefix/web/index.html) and [securefix/api.py](../securefix/api.py).

## 3. User journey

Dashboard, then source selection, source configuration, scan or alert retrieval, vulnerability center, investigation, explicit remediation, validation, independent review, and human review of a draft pull request.

For GitHub in the first scan screen, "scan" means retrieving existing CodeQL alerts and analysis results. The screen must say which of these is true:

- A scan was requested by SecureFix
- A GitHub CodeQL analysis was detected
- Existing alerts were retrieved
- Scan or analysis status is unavailable

Retrieving existing alerts must not be displayed as "Scan completed". SecureFix does not start a CodeQL scan in that first screen.

## 4. Sources

GitHub is the first supported source and reuses [securefix/github/client.py](../securefix/github/client.py). A repository URL must be checked for format, existence, authentication, access, visibility and branch before it is used.

Other providers get an interface. GitLab and Bitbucket stay unavailable until a real API and authentication flow exist. Fake integrations are not added.

Archive URLs, when implemented, must validate the URL, block private and restricted destinations, accept only allowed archive types, reject path traversal, enforce size limits, and extract into a temporary workspace.

Local folders require a local agent. A browser cannot be assumed to read an arbitrary directory. The agent may access only the folder the user explicitly selected. Permanent GitHub tokens must not be given to local build scripts or repository code.

## 5. Scanning and language detection

Language and framework detection uses file inspection first: extensions, manifests, build files and test configuration. A model is not the only classifier.

Generated directories such as `node_modules`, `vendor`, `dist`, `build`, `.venv` and `__pycache__` can be excluded, and the user can see those exclusions. Source directories are not excluded silently.

Scanner support is detected from the actual project and tooling. A language is not treated as supported only because CodeQL can analyze that language in general.

## 6. Validation

The eight stages stay: policy, patch application, build or compile, lint, regression tests, security rescan, original alert resolution, and new-alert detection.

Python checks remain the current implementation until an adapter replaces them for that language. Each adapter reports the tools it actually found. A missing compiler, linter, test runner or scanner is not a pass.

New states may be added: `RUNNING`, `PENDING`, `NOT_APPLICABLE`, `NOT_CONFIGURED` and `NEEDS_HUMAN_REVIEW`. A mandatory check in any state other than `PASSED` cannot produce an accepted fix. Existing saved records that use `SKIPPED` and `ERROR` remain readable.

Post-fix acceptance keeps the current evidence rules. The review does not use the Fix Agent explanation as evidence.

## 7. Persistence

MySQL is the only new database. It is the structured application-history store. JSON files under `runs/` remain the detailed run and artifact records.

One SQL file contains:

- table definitions
- indexes
- constraints
- initialization statements
- reusable SQL query definitions

Application code executes those statements through a MySQL driver. No ORM or migration framework, including SQLAlchemy and Alembic, is introduced unless separately approved. SQL changes are versioned and documented.

Planned entities include sources, scan sessions, detected languages, vulnerabilities, vulnerability history, remediation runs, attempts, validation results, agent activity, pull requests, and audit events. Large artifacts stay in files. MySQL stores their paths.

Compatibility rules:

- Existing `runs/{run_id}/` JSON files remain readable.
- Existing run records are not deleted or rewritten just to introduce MySQL.
- New MySQL records reference existing JSON artifacts through stored paths.
- A new run is written to both MySQL and JSON.
- If one write succeeds and the other fails, the successful write is kept, the failure is recorded and shown, and neither store is treated as if the other write succeeded.
- MySQL history and JSON records must not disagree without that recorded failure.

## 8. Database connection

Connection settings come from environment variables. Credentials are never hardcoded and never returned by the API.

If MySQL cannot be reached, history screens must show that the database is unavailable. They must not show empty history as if no scans or runs exist.

CLI commands that do not need MySQL remain available when MySQL is unavailable. Database initialization is documented before the database is required.

MySQL server, host, user and password are not in the repository today.

## 9. Security boundary

Until execution isolation is implemented, SecureFix must not execute arbitrary repository code from newly connected or untrusted sources. Existing execution remains restricted to approved repositories and environments. A repository is not trusted merely because it is hosted on GitHub.

The current local sandbox runs target code as the current user, with no filesystem or network isolation. That path must not be extended to new sources or new languages.

A documented security review is required before execution is expanded to a new language or a new source. Isolation, secret handling, path checks, archive safety and audit logging are required before that expansion.

Repository files, comments, README text and dependency metadata are untrusted. Instructions found in them must not change SecureFix behavior, reveal secrets, or skip validation.

## 10. API direction

New APIs should cover source validation, scan or alert-retrieval status, vulnerability listing and detail, investigation, remediation, validation results, pull requests, and audit history. Long operations stay asynchronous. Progress should report real stages, not invented percentages.

The existing localhost protections stay until a broader authentication model is approved. Secrets stay out of responses and logs.

## 11. Reports

AI reports must cite the finding, evidence, root cause, exploit scenario, remediation, actual validation results, independent review, remaining risk, and the recommended human action. Missing evidence is stated as unavailable. Validation results, code references, SARIF paths, test outcomes, pull request states and agent decisions are never fabricated.

## 12. Out of scope until later approval

- Starting CodeQL from SecureFix
- Executing code from a newly connected repository
- GitLab or Bitbucket writes
- Local-folder scanning
- Replacing JSON run files
- Automatic remediation after a scan
- Automatic merge or alert dismissal
