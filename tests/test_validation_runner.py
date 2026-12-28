import shutil

import pytest

from securefix.github import GitHubError
from securefix.schemas import (
    REQUIRED_CHECKS,
    CheckName,
    CheckResult,
    CheckStatus,
    ValidationOutcome,
)
from securefix.validation.runner import ValidationRunner, compute_overall

from conftest import ROOT


def ok(name):
    return CheckResult(name=name, status=CheckStatus.PASSED)


class FakeGitHub:
    def __init__(self, download_error=False):
        self.download_error = download_error
        self.commits = []

    def download_tree(self, repo, sha, dest):
        if self.download_error:
            raise GitHubError("404", 404)
        shutil.copytree(ROOT / "demo_target", dest, dirs_exist_ok=True)
        return dest

    def commit_to_new_branch(self, repo, base_sha, branch, files, message):
        self.commits.append({"branch": branch, "files": files, "message": message})
        return "c0ffee0000000000000000000000000000000000"


class FakeSandbox:
    def __init__(self, fail=None):
        self.fail = fail

    def run_checks(self, workspace, proposal):
        out = []
        for name in (CheckName.SANDBOX_APPLY, CheckName.COMPILE, CheckName.RUFF, CheckName.TESTS):
            if name is self.fail:
                out.append(CheckResult(name=name, status=CheckStatus.FAILED, details=f"{name.value} broke"))
                return out
            out.append(ok(name))
        return out


class FakeVerifier:
    def __init__(self, resolved=True, rescan=CheckStatus.PASSED):
        self.resolved = resolved
        self.rescan = rescan

    def wait_for_analysis(self, repo, branch, sha):
        return CheckResult(name=CheckName.CODEQL_RESCAN, status=self.rescan)

    def check_alert_resolved(self, repo, number, branch):
        status = CheckStatus.PASSED if self.resolved else CheckStatus.FAILED
        return CheckResult(name=CheckName.ALERT_RESOLVED, status=status, details="still open")

    def check_no_new_alerts(self, repo, base_ref, branch):
        return ok(CheckName.NO_NEW_ALERTS), []


def runner(tmp_path, gh=None, sandbox=None, verifier=None):
    return ValidationRunner(gh or FakeGitHub(), sandbox or FakeSandbox(), verifier or FakeVerifier(), tmp_path)


def test_all_checks_pass(tmp_path, alert_context, triage, fix_proposal):
    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.PASSED
    assert [c.name for c in report.checks] == list(REQUIRED_CHECKS)
    assert report.branch.startswith("securefix/alert-1-a1-")
    assert list(gh.commits[0]["files"]) == ["app/db.py"]


def test_policy_failure_skips_everything_else(tmp_path, alert_context, triage, fix_proposal):
    bad = fix_proposal.model_copy(update={"unified_diff": fix_proposal.unified_diff.replace("app/db.py", "app/x.py"),
                                          "files_changed": ["app/x.py"]})
    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh).validate(alert_context, triage, bad)
    assert report.overall is ValidationOutcome.FAILED
    assert gh.commits == []
    assert all(c.status is CheckStatus.SKIPPED for c in report.checks[1:])
    assert report.feedback_for_fix_agent.startswith("policy:")


def test_sandbox_failure_is_not_pushed(tmp_path, alert_context, triage, fix_proposal):
    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh, sandbox=FakeSandbox(fail=CheckName.TESTS)).validate(
        alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.FAILED
    assert report.branch is None and gh.commits == []
    assert "tests broke" in report.feedback_for_fix_agent


def test_alert_not_resolved_fails(tmp_path, alert_context, triage, fix_proposal):
    report = runner(tmp_path, verifier=FakeVerifier(resolved=False)).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.FAILED
    assert "alert_resolved" in report.feedback_for_fix_agent


def test_download_error_is_infra_error(tmp_path, alert_context, triage, fix_proposal):
    report = runner(tmp_path, gh=FakeGitHub(download_error=True)).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.ERROR


def test_codeql_timeout_is_infra_error(tmp_path, alert_context, triage, fix_proposal):
    report = runner(tmp_path, verifier=FakeVerifier(rescan=CheckStatus.ERROR)).validate(
        alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.ERROR


@pytest.mark.parametrize("missing", list(REQUIRED_CHECKS))
def test_overall_never_passes_with_missing_check(missing):
    checks = [ok(n) for n in REQUIRED_CHECKS if n is not missing]
    assert compute_overall(checks, python_changed=True) is not ValidationOutcome.PASSED


def test_ruff_skip_only_allowed_without_python():
    checks = [ok(n) for n in REQUIRED_CHECKS if n is not CheckName.RUFF]
    checks.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.SKIPPED))
    assert compute_overall(checks, python_changed=False) is ValidationOutcome.PASSED
    assert compute_overall(checks, python_changed=True) is ValidationOutcome.ERROR
