"""Runs the 8 deterministic checks in order and builds the ValidationReport."""

from __future__ import annotations

import time
from pathlib import Path

from securefix.github.client import GitHubClient, GitHubError
from securefix.schemas import (
    REQUIRED_CHECKS,
    AlertContext,
    CheckName,
    CheckResult,
    CheckStatus,
    FixProposal,
    TriageResult,
    ValidationOutcome,
    ValidationReport,
)
from securefix.validation.codeql_verify import CodeQLVerifier
from securefix.validation.policy import check_policy, parse_unified_diff
from securefix.validation.sandbox import Sandbox


def branch_name(ctx: AlertContext, attempt: int) -> str:
    return f"securefix/alert-{ctx.alert.number}-a{attempt}-{ctx.run_id[:8]}"


def compute_overall(checks: list[CheckResult], python_changed: bool) -> ValidationOutcome:
    """PASSED only when every required check PASSED (Ruff may be SKIPPED if no Python changed)."""
    statuses = [c.status for c in checks]
    if CheckStatus.FAILED in statuses:
        return ValidationOutcome.FAILED
    if CheckStatus.ERROR in statuses:
        return ValidationOutcome.ERROR
    by_name = {c.name: c for c in checks}
    for name in REQUIRED_CHECKS:
        check = by_name.get(name)
        if check is None:
            return ValidationOutcome.ERROR
        if check.status is CheckStatus.PASSED:
            continue
        if check.status is CheckStatus.SKIPPED and name is CheckName.RUFF and not python_changed:
            continue
        return ValidationOutcome.ERROR
    return ValidationOutcome.PASSED


def _not_passing(checks: list[CheckResult]) -> bool:
    return any(c.status in (CheckStatus.FAILED, CheckStatus.ERROR) for c in checks)


class ValidationRunner:
    def __init__(
        self,
        client: GitHubClient,
        sandbox: Sandbox,
        verifier: CodeQLVerifier,
        workspaces_dir: Path,
        max_files: int = 3,
        max_changed_lines: int = 80,
    ):
        self.client = client
        self.sandbox = sandbox
        self.verifier = verifier
        self.workspaces_dir = workspaces_dir
        self.max_files = max_files
        self.max_changed_lines = max_changed_lines

    def validate(self, ctx: AlertContext, triage: TriageResult, proposal: FixProposal) -> ValidationReport:
        checks: list[CheckResult] = []
        branch: str | None = None
        commit_sha: str | None = None
        new_alerts = []
        allowed = triage.remediation_guidance.allowed_files if triage.remediation_guidance else []

        checks.append(check_policy(proposal, allowed, self.max_files, self.max_changed_lines))

        if not _not_passing(checks):
            workspace = self.workspaces_dir / ctx.run_id / f"alert-{ctx.alert.number}-a{proposal.attempt}"
            t0 = time.monotonic()
            try:
                self.client.download_tree(ctx.repo, ctx.commit_sha, workspace)
            except GitHubError as exc:
                checks.append(CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                          details=f"could not download {ctx.commit_sha[:7]}: {exc}",
                                          duration_s=round(time.monotonic() - t0, 2)))
            else:
                checks.extend(self.sandbox.run_checks(workspace, proposal))

        if not _not_passing(checks):
            branch = branch_name(ctx, proposal.attempt)
            t0 = time.monotonic()
            try:
                files = {
                    c.path: (workspace / c.path).read_text(encoding="utf-8")
                    for c in parse_unified_diff(proposal.unified_diff)
                }
                commit_sha = self.client.commit_to_new_branch(
                    ctx.repo, ctx.commit_sha, branch, files,
                    f"SecureFix: fix {ctx.alert.rule_id} (alert #{ctx.alert.number}, attempt {proposal.attempt})",
                )
            except (GitHubError, OSError) as exc:
                checks.append(CheckResult(name=CheckName.CODEQL_RESCAN, status=CheckStatus.ERROR,
                                          details=f"push to {branch} failed: {exc}",
                                          duration_s=round(time.monotonic() - t0, 2)))
                commit_sha = None

        if commit_sha:
            checks.append(self.verifier.wait_for_analysis(ctx.repo, branch, commit_sha))
            if not _not_passing(checks):
                checks.append(self.verifier.check_alert_resolved(ctx.repo, ctx.alert.number, branch))
                no_new, new_alerts = self.verifier.check_no_new_alerts(ctx.repo, ctx.base_ref, branch)
                checks.append(no_new)

        done = {c.name for c in checks}
        for name in REQUIRED_CHECKS:
            if name not in done:
                checks.append(CheckResult(name=name, status=CheckStatus.SKIPPED,
                                          details="not run: an earlier check did not pass"))
        order = {name: i for i, name in enumerate(REQUIRED_CHECKS)}
        checks.sort(key=lambda c: order[c.name])

        python_changed = any(f.endswith(".py") for f in proposal.files_changed)
        overall = compute_overall(checks, python_changed)
        feedback = "\n".join(f"{c.name.value}: {c.details}" for c in checks if c.status is CheckStatus.FAILED)
        return ValidationReport(
            alert_number=ctx.alert.number, attempt=proposal.attempt, branch=branch, commit_sha=commit_sha,
            overall=overall, checks=checks, new_alerts=new_alerts, feedback_for_fix_agent=feedback,
        )
