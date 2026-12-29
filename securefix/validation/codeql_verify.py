"""CodeQL rescan checks on the pushed autofix branch."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Timing, polling and sleeping.
import time
# Type for the injectable sleep and clock functions.
from collections.abc import Callable

# GitHub API client and its error type.
from securefix.github.client import GitHubClient, GitHubError
# Contracts and the "medium or higher" severity set.
from securefix.schemas import MEDIUM_OR_HIGHER, CheckName, CheckResult, CheckStatus, NewAlert, SecuritySeverity


# Build a CheckResult with the elapsed time since t0.
def _result(name: CheckName, status: CheckStatus, details: str, t0: float) -> CheckResult:
    # Round duration to hundredths of a second.
    return CheckResult(name=name, status=status, details=details, duration_s=round(time.monotonic() - t0, 2))


# Runs checks 6-8: CodeQL rescan finished, original alert resolved, no new alerts.
class CodeQLVerifier:
    # Store the client and polling settings.
    def __init__(
        self,
        client: GitHubClient,  # GitHub API client
        timeout_s: int = 1200,  # max seconds to wait for the CodeQL analysis
        poll_s: int = 20,  # seconds between polls
        sleep: Callable[[float], None] = time.sleep,  # injectable so tests do not really sleep
        clock: Callable[[], float] = time.monotonic,  # injectable so tests can fake time
    ):
        # GitHub client.
        self.client = client
        # Wait timeout.
        self.timeout_s = timeout_s
        # Poll interval.
        self.poll_s = poll_s
        # Sleep function.
        self.sleep = sleep
        # Clock function.
        self.clock = clock

    # Check 6: wait for CodeQL to analyse the pushed commit.
    def wait_for_analysis(self, repo: str, branch: str, commit_sha: str) -> CheckResult:
        """Wait until a CodeQL analysis exists for `commit_sha` on `branch`."""
        # Start timer for the reported duration.
        t0 = time.monotonic()
        # Give up after this moment.
        deadline = self.clock() + self.timeout_s
        # Full ref name of the autofix branch.
        ref = f"refs/heads/{branch}"
        # Any API error becomes an ERROR result.
        try:
            # Poll until done, failed or timed out.
            while True:
                # Analyses of exactly the pushed commit.
                analyses = [a for a in self.client.list_analyses(repo, ref=ref)
                            # Older commits do not count.
                            if a.get("commit_sha") == commit_sha]
                # CodeQL workflow runs for the commit (empty if CodeQL runs some other way).
                runs = [r for r in self.client.list_workflow_runs(repo, commit_sha)
                        # Match by workflow name.
                        if "codeql" in (r.get("name") or "").lower()
                        # Ignore runs of the same commit on other branches or for a pull request.
                        and r.get("head_branch", branch) == branch and r.get("event") != "pull_request"]
                # A run that ended badly means the results cannot be trusted.
                failed = [r for r in runs if r.get("status") == "completed"
                          # Skipped and neutral runs are not failures.
                          and r.get("conclusion") not in ("success", "skipped", "neutral")]
                # Report it.
                if failed:
                    # First failed run.
                    run = failed[0]
                    # Infrastructure error.
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                   # Run id, conclusion and link.
                                   f"CodeQL workflow run {run.get('id')} ended with {run.get('conclusion')}: "
                                   f"{run.get('html_url', '')}", t0)
                # One language can finish before another, so wait until no CodeQL run is still going.
                if analyses and all(r.get("status") == "completed" for r in runs):
                    # Errors reported inside the analyses.
                    errors = [a.get("error") for a in analyses if a.get("error")]
                    # The analysis itself failed.
                    if errors:
                        # Infrastructure error.
                        return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                       # The messages.
                                       f"CodeQL analysis reported errors: {errors}", t0)
                    # Every CodeQL run finished and results exist.
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.PASSED,
                                   # Which analysis.
                                   f"CodeQL analysis {analyses[0].get('id')} completed for {commit_sha[:7]}", t0)
                # Waited too long.
                if self.clock() >= deadline:
                    # Infrastructure error with a hint about the workflow trigger.
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                   f"no CodeQL analysis for {commit_sha[:7]} on {ref} after {self.timeout_s}s; "
                                   f"check that the CodeQL workflow runs on pushes to {branch}", t0)
                # Wait before polling again.
                self.sleep(self.poll_s)
        # GitHub API call failed.
        except GitHubError as exc:
            # Infrastructure error.
            return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR, f"GitHub API error: {exc}", t0)

    # Check 7: the original alert is no longer open on the autofix branch.
    def check_alert_resolved(self, repo: str, alert_number: int, branch: str) -> CheckResult:
        # Start timer.
        t0 = time.monotonic()
        # Full ref name of the autofix branch.
        ref = f"refs/heads/{branch}"
        # Fetch the alert's instances on that branch.
        try:
            # Instances of this alert on the branch.
            instances = self.client.list_alert_instances(repo, alert_number, ref=ref)
        # GitHub API call failed.
        except GitHubError as exc:
            # Infrastructure error.
            return _result(CheckName.ALERT_RESOLVED, CheckStatus.ERROR, f"GitHub API error: {exc}", t0)
        # Instances that are still open.
        open_ = [i for i in instances if i.get("state") == "open"]
        # The vulnerability is still detected.
        if open_:
            # Where it is still detected.
            loc = open_[0].get("location", {})
            # FAILED: the fix did not remove the vulnerability (the Fix Agent gets another attempt).
            return _result(CheckName.ALERT_RESOLVED, CheckStatus.FAILED,
                           f"alert #{alert_number} is still open on {ref} at "
                           f"{loc.get('path')}:{loc.get('start_line')}", t0)
        # States found (e.g. "fixed"), or "not present" if the alert has no instance on the branch.
        states = sorted({i.get("state", "?") for i in instances}) or ["not present"]
        # PASSED: the alert is gone on the branch.
        return _result(CheckName.ALERT_RESOLVED, CheckStatus.PASSED,
                       f"alert #{alert_number} not open on {ref} (state: {', '.join(states)})", t0)

    # Check 8: the fix introduced no new medium-or-higher alerts.
    def check_no_new_alerts(self, repo: str, base_ref: str, branch: str) -> tuple[CheckResult, list[NewAlert]]:
        """Alerts open on the branch but not on base, with security severity medium or higher."""
        # Start timer.
        t0 = time.monotonic()
        # Fetch open alerts on base and on the branch.
        try:
            # Alert numbers already open on base.
            base = {a["number"] for a in self.client.list_alerts(repo, state="open", ref=base_ref)}
            # Alerts open on the autofix branch.
            branch_alerts = self.client.list_alerts(repo, state="open", ref=f"refs/heads/{branch}")
        # GitHub API call failed.
        except GitHubError as exc:
            # Infrastructure error, no new alerts listed.
            return _result(CheckName.NO_NEW_ALERTS, CheckStatus.ERROR, f"GitHub API error: {exc}", t0), []

        # New alerts that matter.
        new: list[NewAlert] = []
        # Check each branch alert.
        for alert in branch_alerts:
            # Already present on base, so not caused by the fix.
            if alert["number"] in base:
                # Skip it.
                continue
            # Security severity string, e.g. "high".
            level = (alert.get("rule") or {}).get("security_severity_level")
            # Convert to the enum (None if the rule has no security severity).
            try:
                severity = SecuritySeverity(level) if level else None
            except ValueError:
                return _result(CheckName.NO_NEW_ALERTS, CheckStatus.ERROR,
                               f"unknown severity {level!r} on alert #{alert['number']}", t0), []
            # Low or unknown severity does not fail the check.
            if severity not in MEDIUM_OR_HIGHER:
                # Skip it.
                continue
            # Location of the newest instance.
            loc = (alert.get("most_recent_instance") or {}).get("location", {})
            # Record the new alert.
            new.append(NewAlert(number=alert["number"], rule_id=alert["rule"]["id"],
                                security_severity_level=severity,
                                path=loc.get("path", ""), line=loc.get("start_line", 1)))
        # The fix introduced new problems.
        if new:
            # Human-readable list of new alerts.
            listed = ", ".join(f"#{a.number} {a.rule_id} ({a.security_severity_level.value}) "
                               f"{a.path}:{a.line}" for a in new)
            # FAILED with the list (also returned so it can go into the record).
            return _result(CheckName.NO_NEW_ALERTS, CheckStatus.FAILED, f"new alerts: {listed}", t0), new
        # No new medium-or-higher alerts.
        return _result(CheckName.NO_NEW_ALERTS, CheckStatus.PASSED,
                       "0 new medium-or-higher alerts", t0), []
