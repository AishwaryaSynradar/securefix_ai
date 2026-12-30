# SecureFix AI: Local Agent Architecture

## Sessions

A local session starts only after the user grants explicit folder permission. The session is short-lived and expires after 15 minutes. Inspection lists files inside that folder and rejects paths that resolve outside it.

## Execution

Local execution is blocked. `POST /api/local/sessions/{id}/execute` returns 403 while isolation is not approved. The existing `LocalExecutor` is not used for local folders.

## Archives

Archive intake accepts HTTPS `.zip`, `.tar.gz`, and `.tgz` URLs. It rejects credentials, custom ports, query strings, private or local addresses, redirects to those addresses, unsafe member paths, oversized downloads, and too many files. Inspection does not execute archive contents. Temporary files are removed after inspection.

## Patches and pull requests

A saved unified diff can be previewed or downloaded from `/api/runs/{run_id}/alerts/{number}/patch`. Pull requests stay limited to the authorized GitHub repository. SecureFix never merges.

## Scanning and other providers

Local CodeQL scanning is claimed only if it is actually implemented. The current product checks whether the CodeQL CLI is installed and still reports that SecureFix does not start a local scan.

GitLab and Bitbucket stay unavailable because no real provider API is implemented.
