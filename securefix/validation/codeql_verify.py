"""CodeQL rescan checks on the pushed autofix branch."""

from __future__ import annotations

import time
from collections.abc import Callable

from securefix.github.client import GitHubClient, GitHubError
from securefix.schemas import MEDIUM_OR_HIGHER, CheckName, CheckResult, CheckStatus, NewAlert, SecuritySeverity


def _result(name: CheckName, status: CheckStatus, details: str, t0: float) -> CheckResult:
    return CheckResult(name=name, status=status, details=details, duration_s=round(time.monotonic() - t0, 2))


class CodeQLVerifier:
    def __init__(
        self,
        client: GitHubClient,
        timeout_s: int = 1200,
        poll_s: int = 20,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.client = client
        self.timeout_s = timeout_s
        self.poll_s = poll_s
        self.sleep = sleep
        self.clock = clock

    def wait_for_analysis(self, repo: str, branch: str, commit_sha: str) -> CheckResult:
        """Wait until a CodeQL analysis exists for `commit_sha` on `branch`."""
        t0 = time.monotonic()
        deadline = self.clock() + self.timeout_s
        ref = f"refs/heads/{branch}"
        try:
            while True:
                analyses = [a for a in self.client.list_analyses(repo, ref=ref)
                            if a.get("commit_sha") == commit_sha]
                if analyses:
                    errors = [a.get("error") for a in analyses if a.get("error")]
                    if errors:
                        return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                       f"CodeQL analysis reported errors: {errors}", t0)
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.PASSED,
                                   f"CodeQL analysis {analyses[0].get('id')} completed for {commit_sha[:7]}", t0)
                failed = [r for r in self.client.list_workflow_runs(repo, commit_sha)
                          if "codeql" in (r.get("name") or "").lower()
                          and r.get("status") == "completed" and r.get("conclusion") != "success"]
                if failed:
                    run = failed[0]
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                   f"CodeQL workflow run {run.get('id')} ended with {run.get('conclusion')}: "
                                   f"{run.get('html_url', '')}", t0)
                if self.clock() >= deadline:
                    return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR,
                                   f"no CodeQL analysis for {commit_sha[:7]} on {ref} after {self.timeout_s}s; "
                                   "check that the CodeQL workflow runs on securefix/** branches", t0)
                self.sleep(self.poll_s)
        except GitHubError as exc:
            return _result(CheckName.CODEQL_RESCAN, CheckStatus.ERROR, f"GitHub API error: {exc}", t0)

    def check_alert_resolved(self, repo: str, alert_number: int, branch: str) -> CheckResult:
        t0 = time.monotonic()
        ref = f"refs/heads/{branch}"
        try:
            instances = self.client.list_alert_instances(repo, alert_number, ref=ref)
        except GitHubError as exc:
            return _result(CheckName.ALERT_RESOLVED, CheckStatus.ERROR, f"GitHub API error: {exc}", t0)
        open_ = [i for i in instances if i.get("state") == "open"]
        if open_:
            loc = open_[0].get("location", {})
            return _result(CheckName.ALERT_RESOLVED, CheckStatus.FAILED,
                           f"alert #{alert_number} is still open on {ref} at "
                           f"{loc.get('path')}:{loc.get('start_line')}", t0)
        states = sorted({i.get("state", "?") for i in instances}) or ["not present"]
        return _result(CheckName.ALERT_RESOLVED, CheckStatus.PASSED,
                       f"alert #{alert_number} not open on {ref} (state: {', '.join(states)})", t0)

    def check_no_new_alerts(self, repo: str, base_ref: str, branch: str) -> tuple[CheckResult, list[NewAlert]]:
        """Alerts open on the branch but not on base, with security severity medium or higher."""
        t0 = time.monotonic()
        try:
            base = {a["number"] for a in self.client.list_alerts(repo, state="open", ref=base_ref)}
            branch_alerts = self.client.list_alerts(repo, state="open", ref=f"refs/heads/{branch}")
        except GitHubError as exc:
            return _result(CheckName.NO_NEW_ALERTS, CheckStatus.ERROR, f"GitHub API error: {exc}", t0), []

        new: list[NewAlert] = []
        for alert in branch_alerts:
            if alert["number"] in base:
                continue
            level = (alert.get("rule") or {}).get("security_severity_level")
            severity = SecuritySeverity(level) if level else None
            if severity not in MEDIUM_OR_HIGHER:
                continue
            loc = (alert.get("most_recent_instance") or {}).get("location", {})
            new.append(NewAlert(number=alert["number"], rule_id=alert["rule"]["id"],
                                security_severity_level=severity,
                                path=loc.get("path", ""), line=loc.get("start_line", 1)))
        if new:
            listed = ", ".join(f"#{a.number} {a.rule_id} ({a.security_severity_level.value}) "
                               f"{a.path}:{a.line}" for a in new)
            return _result(CheckName.NO_NEW_ALERTS, CheckStatus.FAILED, f"new alerts: {listed}", t0), new
        return _result(CheckName.NO_NEW_ALERTS, CheckStatus.PASSED,
                       "0 new medium-or-higher alerts", t0), []
