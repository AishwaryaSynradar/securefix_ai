import shutil

import pytest

from securefix.github import GitHubError
from securefix.schemas import (
    REQUIRED_CHECKS,
    AlertContext,
    CheckName,
    CheckResult,
    CheckStatus,
    ValidationOutcome,
)
from securefix.validation.policy import reconstruct
from securefix.validation.runner import ValidationRunner, compute_overall

from conftest import ROOT, load_example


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
        # Pretend the diff was applied.
        ctx = AlertContext.model_validate(load_example("alert_context"))
        for s in reconstruct(ctx.code_context, proposal.unified_diff):
            lines = (workspace / s.path).read_text(encoding="utf-8").splitlines()
            new = s.content.splitlines()
            lines[s.start_line - 1:s.end_line] = new
            (workspace / s.path).write_text("\n".join(lines) + "\n", encoding="utf-8")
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


class TamperedSandbox(FakeSandbox):
    def run_checks(self, workspace, proposal):
        out = super().run_checks(workspace, proposal)
        path = workspace / "app/db.py"
        path.write_text(path.read_text(encoding="utf-8").replace("(name,)", "(name,) "), encoding="utf-8")
        return out


def test_reconstruction_mismatch_blocks_push(tmp_path, alert_context, triage, fix_proposal):
    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh, sandbox=TamperedSandbox()).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.ERROR and gh.commits == [] and report.branch is None
    assert "differs" in report.checks[1].details


def test_failed_push_clears_branch(tmp_path, alert_context, triage, fix_proposal):
    class Denied(FakeGitHub):
        def commit_to_new_branch(self, *args):
            raise GitHubError("403", 403)

    report = runner(tmp_path, gh=Denied()).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.ERROR and report.branch is None and report.commit_sha is None


def test_removed_definition_overrides_policy(tmp_path, alert_context, triage, fix_proposal):
    class Removing(FakeSandbox):
        def run_checks(self, workspace, proposal):
            return [ok(CheckName.SANDBOX_APPLY), ok(CheckName.COMPILE),
                    CheckResult(name=CheckName.POLICY, status=CheckStatus.FAILED, details="fix removes: x")]

    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh, sandbox=Removing()).validate(alert_context, triage, fix_proposal)
    assert [c.name for c in report.checks] == list(REQUIRED_CHECKS)
    assert report.checks[0].status is CheckStatus.FAILED and gh.commits == []


def test_non_python_change_is_not_pushed(tmp_path, alert_context, triage, fix_proposal):
    guidance = triage.remediation_guidance.model_copy(update={"allowed_files": ["app/x.txt"]})
    t = triage.model_copy(update={"remediation_guidance": guidance})
    p = fix_proposal.model_copy(update={"files_changed": ["app/x.txt"],
                                        "unified_diff": fix_proposal.unified_diff.replace("app/db.py", "app/x.txt")})

    class Plain:
        def run_checks(self, workspace, proposal):
            return [ok(CheckName.SANDBOX_APPLY)]

    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh, sandbox=Plain()).validate(alert_context, t, p)
    assert report.overall is ValidationOutcome.ERROR and gh.commits == []


def test_crlf_is_preserved_on_push(tmp_path, alert_context, triage, fix_proposal):
    class Crlf(FakeSandbox):
        def run_checks(self, workspace, proposal):
            out = super().run_checks(workspace, proposal)
            path = workspace / "app/db.py"
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
            return out

    gh = FakeGitHub()
    report = runner(tmp_path, gh=gh, sandbox=Crlf()).validate(alert_context, triage, fix_proposal)
    assert report.overall is ValidationOutcome.PASSED
    assert "\r\n" in gh.commits[0]["files"]["app/db.py"]
