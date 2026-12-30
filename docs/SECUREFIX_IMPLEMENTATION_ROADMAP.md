# SecureFix AI: Implementation Roadmap

This roadmap follows [SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md](SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md) and [SECUREFIX_TARGET_ARCHITECTURE.md](SECUREFIX_TARGET_ARCHITECTURE.md). Later phases start only after the previous phase is approved.

## Phase 0: Assessment

Status: approved.

Phase 0 writes documentation only. It does not change application code, tests, workflows or environment files.

Phase 0 is complete only after all four documents are reviewed and approved:

- [SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md](SECUREFIX_CURRENT_ARCHITECTURE_ASSESSMENT.md)
- [SECUREFIX_TARGET_ARCHITECTURE.md](SECUREFIX_TARGET_ARCHITECTURE.md)
- this roadmap
- [SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md](SECUREFIX_PENDING_WORK_AND_CLARIFICATIONS.md)

Do not start Phase 1 or modify application code until that explicit approval is received. Writing the documents does not finish Phase 0.

## Rules for every later phase

- Keep existing tests passing. Do not remove tests to make a suite pass.
- Do not hardcode scan results, validation success, or AI explanations.
- Scanning must not start remediation. The user selects alerts.
- Do not merge, dismiss alerts, or force-push.
- Do not execute untrusted repository code without isolation.
- Keep retry, restore commits, the shared `autofix` branch, and the shared draft pull request.
- Report unsupported behavior as unsupported.

## Phase 1: GitHub command center

Status: implemented. The user later asked to complete all remaining phases.

Scope:

- Let the user enter an HTTPS GitHub repository URL and choose a branch. Other source types stay unavailable.
- Remediation is authorized only for runtime `settings.target_repo` and `settings.target_ref`. `.env.example` is not runtime authorization.
- The backend enforces repository, branch, and a confirmation bound to those values and the selected alert numbers.
- A newly connected repository is read-only. Phase 1 does not execute its code.
- Retrieve existing GitHub CodeQL analyses and alerts. Do not claim that SecureFix started or completed a scan.
- Label the result as a detected GitHub CodeQL analysis, retrieved existing alerts, or unavailable analysis status.
- Show the refs GitHub actually returned. Alert numbers are repository-wide.
- Add overview, repository, retrieval, vulnerability-center, and history screens that use real data.
- Introduce MySQL and the single SQL file. Follow the persistence and connection rules in the target architecture.
- Keep CLI commands that do not need MySQL working when MySQL is unavailable.
- API and testing documents for this phase are [SECUREFIX_API_SPECIFICATION.md](SECUREFIX_API_SPECIFICATION.md) and [SECUREFIX_TESTING_STRATEGY.md](SECUREFIX_TESTING_STRATEGY.md).

Not in Phase 1: starting CodeQL, other languages, local folders, archive intake, GitLab, Bitbucket, or Phase 2 screens.

## Phase 2: Investigation and remediation screens

Status: implemented. Context window and file limits are configurable. Investigation tabs show saved SARIF flow when it exists. The remediation workspace shows the finding before Start AI Fix.

Scope:

- Show saved context, SARIF attack path, and the review report.
- Add a remediation workspace that shows the finding before a fix starts.
- Keep the current agents, retry limit and validation rules.
- Context limits stay configurable and the stored context remains the context the agents saw.

## Security isolation, before new execution

Status: requirements and review written. The review did not pass. New execution stays blocked.

This work comes before Phase 3 execution of non-Python target code and before Phase 4 local execution.

Until isolation exists:

- Do not execute arbitrary repository code from newly connected or untrusted sources.
- Keep current execution limited to approved repositories and environments.
- Do not treat a GitHub repository as trusted only because it is hosted on GitHub.

Before expanding execution to a new language or source, write `docs/SECUREFIX_SECURITY_REQUIREMENTS.md` and complete a documented security review. Isolation must cover a least-privilege execution environment, resource limits, restricted network access, no host credentials in the build environment, secret redaction, path traversal prevention, and temporary-file cleanup.

## Phase 3: Language detection and adapters

Status: detection and registry implemented. Only the approved Python path is supported. Other languages are not executed.

Start execution for a new language only after the isolation review for that language.

Scope:

- Deterministic language and framework detection.
- A language registry and adapters for Python and later languages.
- Detect actual compilers, linters, test tools and scanners.
- A missing tool or unsupported case goes to human review.
- Build and test each adapter separately.
- Write `docs/SECUREFIX_MULTI_LANGUAGE_ARCHITECTURE.md`.

The current Python checks stay the Python adapter's starting point. Other languages are not marked supported until their tools and tests exist.

## Phase 4: Local folders and other sources

Status: read-only local sessions, archive inspection, and patch download implemented. Local execution, local CodeQL scanning, GitLab, and Bitbucket stay unavailable.

Start local execution only after the isolation review for local scanning.

Scope:

- Local agent registration, short-lived sessions, and explicit folder permission.
- Scan only inside the selected folder.
- Patch preview and explicit patch application for local work.
- Archive intake with URL checks, SSRF blocking, type checks, traversal checks and size limits.
- Write `docs/SECUREFIX_LOCAL_AGENT_ARCHITECTURE.md`.
- Confirm local CodeQL CLI availability before claiming local CodeQL scanning.
- Add GitLab or Bitbucket only with a real supported API. Otherwise leave the provider unavailable.

Pull request creation stays limited to a connected GitHub repository with authorized Git operations.

## Phase 5: Operations screens

Status: implemented from saved runs, retrieval sessions, and MySQL when the database is available.

Scope:

- Pull request management, with AI accepted, human approved, and merged shown as different states.
- Security intelligence with a stated denominator for every rate.
- Scan comparison using a stable finding identity.
- Scan history and audit history from MySQL, with JSON artifacts still linked by path.
- Batch investigation may be added. Batch remediation still requires explicit user action and the existing validation rules.

## Documents by phase

| Phase | Documents |
|---|---|
| Phase 0 | Current assessment, target architecture, this roadmap, pending work |
| Phase 1 | API specification, testing strategy |
| Before new execution | Security requirements and review |
| Phase 3 | Multi-language architecture |
| Phase 4 | Local agent architecture |

Existing documents such as [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md) are updated when a later phase changes the behavior they describe.
