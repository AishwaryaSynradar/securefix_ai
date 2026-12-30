# SecureFix AI: Isolation Security Review

Date: 30 Dec 2026.

## Scope

This review covers execution of newly connected repositories, non-Python languages, archives, and local folders. It does not re-approve the existing trusted Python path for the runtime authorized repository.

## Evidence

- [securefix/validation/sandbox.py](../securefix/validation/sandbox.py) `LocalExecutor` runs commands as the current user with an environment allowlist. It does not provide filesystem or network isolation.
- Docker is not installed in the current environment.
- The CodeQL CLI is not on `PATH` in the current environment.
- [securefix/isolation.py](../securefix/isolation.py) reports `ready_for_new_execution: false` and rejects every execution kind other than the approved GitHub Python path.
- Local folder and archive APIs inspect files and then delete temporary archive workspaces. They do not run project commands.

## Findings

| Control | Status |
|---|---|
| Least-privilege environment | Not available for new sources |
| Resource limits | Not available for new sources |
| Restricted network | Not available for new sources |
| No host credentials | Existing sandbox allowlist only; not a container boundary |
| Secret redaction | Existing API and CLI masking remains |
| Path checks | Local and archive inspection reject paths outside the selected folder |
| Cleanup | Archive inspection removes the downloaded archive and extract folder |

## Decision

The review does not pass for new execution.

SecureFix must not execute code from a newly connected repository, another language, an archive, or a local folder. A later review can reopen this decision only after an isolated executor provides the controls in [SECUREFIX_SECURITY_REQUIREMENTS.md](SECUREFIX_SECURITY_REQUIREMENTS.md).
