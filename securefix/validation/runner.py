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
from securefix.languages import SUPPORTED_SUFFIXES
from securefix.validation.sandbox import Sandbox


# Commit message prefixes that mark SecureFix's own commits.
FIX_PREFIX = "SecureFix: fix "
UNDO_PREFIX = "SecureFix: undo "


# Hidden marker in a pull request body recording that one pushed fix was accepted.
def accepted_marker(alert: int, sha: str) -> str:
    return f"<!-- securefix-accepted alert={alert} commit={sha} -->"


def has_stacked_fix(commits: list[dict], body: str, branch: str) -> bool:
    """True when some accepted fix is stacked; raises on foreign or unaccepted commits."""
    undone = {c["commit"]["message"].removeprefix(UNDO_PREFIX).split(" ")[0] for c in commits
              if c["commit"]["message"].startswith(UNDO_PREFIX)}
    stacked = False
    for c in commits:
        message, sha = c["commit"]["message"], c["sha"]
        if message.startswith(UNDO_PREFIX):
            continue
        if not message.startswith(FIX_PREFIX):
            raise GitHubError(f"autofix unavailable: {branch} has a commit not made by SecureFix ({sha[:7]})")
        if sha in undone:
            continue
        if f"commit={sha} -->" not in body:
            raise GitHubError(f"autofix unavailable: {branch} holds an unaccepted change ({sha[:7]})")
        stacked = True
    return stacked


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
    blocked = {CheckStatus.ERROR, CheckStatus.RUNNING, CheckStatus.PENDING, CheckStatus.NOT_APPLICABLE,
               CheckStatus.NOT_CONFIGURED, CheckStatus.NEEDS_HUMAN_REVIEW}
    if any(status in blocked for status in statuses):
        # Not the fix's fault, and not a pass.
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
    return any(c.status is not CheckStatus.PASSED and not (
        c.status is CheckStatus.SKIPPED and c.name is CheckName.RUFF) for c in checks)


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
        branch: str = "autofix",  # shared branch for every fix
    ):
        self.branch = branch
        # Branch head to build on when it differs from the context commit but has the same contents.
        self._heads: dict[tuple[str, int], str] = {}
        # Latest pushed commit, so even an interrupted validation can be undone.
        self.pending: str | None = None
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

    # Get the shared branch ready and return the (ref, sha) to read the alert from, if stacked.
    def prepare(self, repo: str, alert: dict, run_id: str) -> tuple[str, str] | None:
        branch = self.branch
        instance = alert["most_recent_instance"]
        base_ref = instance["ref"]
        base = base_ref.removeprefix("refs/heads/")
        if not base_ref.startswith("refs/heads/") or base == branch:
            raise GitHubError(f"autofix unavailable: cannot fix an alert reported on {base_ref}")
        pull = self.client.find_open_pull(repo, branch, base)
        if pull and not pull.get("draft"):
            raise GitHubError(f"autofix unavailable: pull request #{pull['number']} from {branch} is not a draft")
        base_head = self.client.get_branch_sha(repo, base)
        head = self.client.find_branch(repo, branch)
        stacked = False
        if head is not None and head != base_head:
            diff = self.client.compare(repo, base_head, head)
            if diff["status"] == "behind":
                self.client.fast_forward(repo, branch, head, base_head)
                head = base_head
            elif diff["status"] == "ahead" and diff.get("total_commits", 0) <= len(diff["commits"]):
                stacked = has_stacked_fix(diff["commits"], (pull or {}).get("body") or "", branch)
            else:
                raise GitHubError(f"autofix unavailable: {branch} has diverged from {base}")
        if stacked:
            ref = f"refs/heads/{branch}"
        else:
            ref = base_ref
            if head is not None and head != instance["commit_sha"]:
                # Same contents under a later restore commit, or a newer base.
                self._heads[(run_id, alert["number"])] = head
            if instance["commit_sha"] == base_head:
                return None
        sha = head if stacked else base_head
        scan = self.verifier.wait_for_analysis(repo, ref.removeprefix("refs/heads/"), sha)
        if scan.status is not CheckStatus.PASSED:
            raise GitHubError(f"autofix unavailable: {scan.details}")
        return ref, sha

    # The commit the next push for this alert must build on.
    def _head(self, ctx: AlertContext) -> str:
        return self._heads.get((ctx.run_id, ctx.alert.number), ctx.commit_sha)

    # Undo an attempt that was pushed but not accepted into the pull request.
    def undo(self, ctx: AlertContext, sha: str) -> str:
        restored = self.client.restore_branch(ctx.repo, self.branch, sha, self._head(ctx),
                                              f"{UNDO_PREFIX}{sha} (alert #{ctx.alert.number})")
        self.pending = None
        self._heads[(ctx.run_id, ctx.alert.number)] = restored
        return restored

    # Run checks 1-8 in order, stopping at the first that does not pass, and build the report.
    def validate(self, ctx: AlertContext, triage: TriageResult, proposal: FixProposal) -> ValidationReport:
        self.pending = None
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
                    unsupported = [f for f in proposal.files_changed
                                   if Path(f).suffix.lower() not in SUPPORTED_SUFFIXES]
                    if unsupported:
                        stop = "only Python, PHP, JavaScript, HTML, and CSS changes can be validated"
                    else:
                        stop = reconstruction_mismatch(ctx, proposal.unified_diff, workspace)
                    if stop:
                        checks = [c for c in checks if c.name is not CheckName.SANDBOX_APPLY]
                        checks.append(CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                                  details=stop))

        # Push only if everything local passed.
        if not _not_passing(checks):
            # Autofix branch name.
            branch = self.branch
            # Start timer for a possible push error.
            t0 = time.monotonic()
            # Commit the fixed files to the shared branch.
            try:
                # New content of each changed file, read from the patched workspace.
                files = {
                    c.path: _read_exact(workspace / c.path)
                    for c in parse_unified_diff(proposal.unified_diff)
                }
                # Commit to the shared branch on GitHub (this triggers CodeQL).
                commit_sha = self.client.commit_to_branch(
                    ctx.repo, self._head(ctx), branch, files,
                    # Commit message.
                    f"{FIX_PREFIX}{ctx.alert.rule_id} (alert #{ctx.alert.number}, attempt {proposal.attempt}, "
                    f"run {ctx.run_id[:8]})",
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
            self.pending = commit_sha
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
