"""Runs the 8 deterministic checks in order and builds the ValidationReport."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Measure how long steps take.
import time
# Filesystem paths for workspaces.
from pathlib import Path

# GitHub API client and its error type.
from securefix.github.client import GitHubClient, GitHubError
# Contracts used by the runner.
from securefix.schemas import (
    REQUIRED_CHECKS,  # the 8 checks in order
    AlertContext,  # alert + code context
    CheckName,  # check identifiers
    CheckResult,  # result of one check
    CheckStatus,  # PASSED / FAILED / ERROR / SKIPPED
    FixProposal,  # Fix Agent output
    TriageResult,  # Review Agent output
    ValidationOutcome,  # overall PASSED / FAILED / ERROR
    ValidationReport,  # full validation result
)
# Checks 6-8 (CodeQL rescan).
from securefix.validation.codeql_verify import CodeQLVerifier
# Check 1 (policy) and the diff parser.
from securefix.validation.policy import DiffError, check_policy, parse_unified_diff, reconstruct
# Checks 2-5 (apply, compile, Ruff, tests).
from securefix.validation.sandbox import Sandbox


# Name of the autofix branch, unique per alert, attempt and run.
def branch_name(ctx: AlertContext, attempt: int) -> str:
    # e.g. securefix/alert-7-a1-1a2b3c4d
    return f"securefix/alert-{ctx.alert.number}-a{attempt}-{ctx.run_id[:8]}"


# Combine all check results into one overall outcome.
def compute_overall(checks: list[CheckResult], python_changed: bool) -> ValidationOutcome:
    """PASSED only when every required check PASSED (Ruff may be SKIPPED if no Python changed)."""
    # Status of every check.
    statuses = [c.status for c in checks]
    # Any FAILED: the fix is wrong, so retry with feedback.
    if CheckStatus.FAILED in statuses:
        # Fix's fault.
        return ValidationOutcome.FAILED
    # Any ERROR: infrastructure problem, so send to human review.
    if CheckStatus.ERROR in statuses:
        # Not the fix's fault.
        return ValidationOutcome.ERROR
    # Look up checks by name.
    by_name = {c.name: c for c in checks}
    # Every required check must be present and passing.
    for name in REQUIRED_CHECKS:
        # Result for this check, if any.
        check = by_name.get(name)
        # Missing check: never approve without full validation.
        if check is None:
            # Treat as error.
            return ValidationOutcome.ERROR
        # Passed: fine.
        if check.status is CheckStatus.PASSED:
            # Next check.
            continue
        # The only allowed skip: Ruff when no Python file changed.
        if check.status is CheckStatus.SKIPPED and name is CheckName.RUFF and not python_changed:
            # Next check.
            continue
        # Any other skip means validation was incomplete.
        return ValidationOutcome.ERROR
    # Everything passed.
    return ValidationOutcome.PASSED


# True if any check so far FAILED or ERRORed (used to stop early).
def _not_passing(checks: list[CheckResult]) -> bool:
    # Look for a non-passing status.
    return any(c.status in (CheckStatus.FAILED, CheckStatus.ERROR) for c in checks)


# Runs all validation checks for one fix proposal.
# Read a file exactly as stored, keeping its line endings.
def _read_exact(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# Explain why the reconstructed change differs from the patched workspace, or return "".
def reconstruction_mismatch(ctx: AlertContext, diff: str, workspace: Path) -> str:
    try:
        for snippet in reconstruct(ctx.code_context, diff):
            # Same line splitting as ContextBuilder.
            actual = _read_exact(workspace / snippet.path).splitlines()
            expected = snippet.content.removesuffix("\n").split("\n")
            got = actual[snippet.start_line - 1:snippet.end_line]
            if got != expected:
                line = next((i for i, (a, b) in enumerate(zip(expected, got, strict=False)) if a != b),
                            min(len(expected), len(got)))
                return f"reconstructed code differs from the patched {snippet.path} at line {snippet.start_line + line}"
    except (DiffError, OSError, UnicodeDecodeError) as exc:
        return f"could not verify reconstructed code: {exc}"
    return ""


class ValidationRunner:
    # Store dependencies and policy limits.
    def __init__(
        self,
        client: GitHubClient,  # GitHub API client
        sandbox: Sandbox,  # runs apply/compile/Ruff/tests
        verifier: CodeQLVerifier,  # runs CodeQL rescan checks
        workspaces_dir: Path,  # where repo snapshots are downloaded
        max_files: int = 3,  # policy: max changed files
        max_changed_lines: int = 80,  # policy: max changed lines
    ):
        # GitHub client.
        self.client = client
        # Sandbox.
        self.sandbox = sandbox
        # CodeQL verifier.
        self.verifier = verifier
        # Workspaces root folder.
        self.workspaces_dir = workspaces_dir
        # File limit.
        self.max_files = max_files
        # Line limit.
        self.max_changed_lines = max_changed_lines

    # Run checks 1-8 in order, stopping at the first that does not pass, and build the report.
    def validate(self, ctx: AlertContext, triage: TriageResult, proposal: FixProposal) -> ValidationReport:
        # Results collected so far.
        checks: list[CheckResult] = []
        # Autofix branch (set only if we push).
        branch: str | None = None
        # Pushed commit SHA (set only if the push works).
        commit_sha: str | None = None
        # New alerts found by check 8.
        new_alerts = []
        # Files the Review Agent allowed the fix to touch.
        allowed = triage.remediation_guidance.allowed_files if triage.remediation_guidance else []

        # Check 1: policy (no network or sandbox needed).
        checks.append(check_policy(proposal, allowed, self.max_files, self.max_changed_lines))

        # Checks 2-5 only if policy passed.
        if not _not_passing(checks):
            # Fresh folder for this alert and attempt.
            workspace = self.workspaces_dir / ctx.run_id / f"alert-{ctx.alert.number}-a{proposal.attempt}"
            # Start timer for a possible download error.
            t0 = time.monotonic()
            # Download the repository at the alert's commit.
            try:
                # Extract the tarball into the workspace.
                self.client.download_tree(ctx.repo, ctx.commit_sha, workspace)
            # Download failed.
            except GitHubError as exc:
                # Infrastructure error.
                checks.append(CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                          details=f"could not download {ctx.commit_sha[:7]}: {exc}",
                                          duration_s=round(time.monotonic() - t0, 2)))
            # Download worked.
            else:
                # Run apply, compile, Ruff and tests.
                local = self.sandbox.run_checks(workspace, proposal)
                # A removed definition overrides the earlier policy pass.
                checks = [c for c in checks if c.name not in {r.name for r in local}] + local
                if not _not_passing(checks):
                    if not any(f.endswith(".py") for f in proposal.files_changed):
                        # Python-only scope: do not push anything else.
                        stop = "only Python changes can be validated"
                    else:
                        stop = reconstruction_mismatch(ctx, proposal.unified_diff, workspace)
                    if stop:
                        checks = [c for c in checks if c.name is not CheckName.SANDBOX_APPLY]
                        checks.append(CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                                  details=stop))

        # Push only if everything local passed.
        if not _not_passing(checks):
            # Autofix branch name.
            branch = branch_name(ctx, proposal.attempt)
            # Start timer for a possible push error.
            t0 = time.monotonic()
            # Commit the fixed files to a new branch.
            try:
                # New content of each changed file, read from the patched workspace.
                files = {
                    c.path: _read_exact(workspace / c.path)
                    for c in parse_unified_diff(proposal.unified_diff)
                }
                # Create the commit and branch on GitHub (this triggers CodeQL).
                commit_sha = self.client.commit_to_new_branch(
                    ctx.repo, ctx.commit_sha, branch, files,
                    # Commit message.
                    f"SecureFix: fix {ctx.alert.rule_id} (alert #{ctx.alert.number}, attempt {proposal.attempt})",
                )
            # Push or file read failed.
            except (GitHubError, OSError, UnicodeDecodeError) as exc:
                # Infrastructure error recorded under the rescan check.
                checks.append(CheckResult(name=CheckName.CODEQL_RESCAN, status=CheckStatus.ERROR,
                                          details=f"push to {branch} failed: {exc}",
                                          duration_s=round(time.monotonic() - t0, 2)))
                # Nothing was pushed.
                commit_sha, branch = None, None

        # Checks 6-8 only if the commit was pushed.
        if commit_sha:
            # Check 6: wait for CodeQL to analyse the commit.
            checks.append(self.verifier.wait_for_analysis(ctx.repo, branch, commit_sha))
            # Checks 7-8 only if the analysis finished.
            if not _not_passing(checks):
                # Check 7: original alert is resolved.
                checks.append(self.verifier.check_alert_resolved(ctx.repo, ctx.alert.number, branch))
                # Check 8: no new medium-or-higher alerts.
                no_new, new_alerts = self.verifier.check_no_new_alerts(ctx.repo, ctx.base_ref, branch)
                # Record check 8.
                checks.append(no_new)

        # Names of checks that ran.
        done = {c.name for c in checks}
        # Mark every check that did not run as SKIPPED so the report always lists all 8.
        for name in REQUIRED_CHECKS:
            # Not run.
            if name not in done:
                # SKIPPED with the reason.
                checks.append(CheckResult(name=name, status=CheckStatus.SKIPPED,
                                          details="not run: an earlier check did not pass"))
        # Position of each check in the standard order.
        order = {name: i for i, name in enumerate(REQUIRED_CHECKS)}
        # Sort results into the standard order.
        checks.sort(key=lambda c: order[c.name])

        # Whether any Python file changed (decides if Ruff may be skipped).
        python_changed = any(f.endswith(".py") for f in proposal.files_changed)
        # Overall outcome.
        overall = compute_overall(checks, python_changed)
        # Details of failed checks, sent to the Fix Agent on the next attempt.
        feedback = "\n".join(f"{c.name.value}: {c.details}" for c in checks if c.status is CheckStatus.FAILED)
        # Build the report.
        return ValidationReport(
            alert_number=ctx.alert.number, attempt=proposal.attempt, branch=branch, commit_sha=commit_sha,
            overall=overall, checks=checks, new_alerts=new_alerts, feedback_for_fix_agent=feedback,
        )
