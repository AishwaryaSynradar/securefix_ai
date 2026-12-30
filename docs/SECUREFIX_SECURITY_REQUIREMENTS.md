# SecureFix AI: Security Requirements

These requirements apply before SecureFix executes code from a newly connected repository, another language, an archive, or a local folder.

## Required controls

- Least-privilege execution environment.
- Resource limits for CPU, memory, process count, and runtime.
- Restricted network access during untrusted execution.
- No host credentials in the build or test environment.
- Secret redaction in logs, API responses, and saved records.
- Path checks that reject traversal and extraction outside the selected folder.
- Cleanup of temporary workspaces and archives.

## Current isolation status

The approved GitHub and Python path still uses the existing local executor for the runtime `settings.target_repo`. That executor runs as the current user. It is not extended to any new source.

Docker is not available in the current environment, and the isolation review has not approved a new executor. Until those conditions change:

- Local folders and archives may be inspected.
- Their code is not executed.
- Newly connected GitHub repositories remain read-only for remediation.
- Other languages are detected, not executed.

## Review result

The documented review is in [SECUREFIX_SECURITY_REVIEW.md](SECUREFIX_SECURITY_REVIEW.md). New execution stays blocked because the required isolation is not in place.
