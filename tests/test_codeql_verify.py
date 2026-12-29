from securefix.github import GitHubError
from securefix.schemas import CheckStatus
from securefix.validation.codeql_verify import CodeQLVerifier

SHA = "def4560000000000000000000000000000000000"
BRANCH = "securefix/alert-1-a1-run"


def alert(number, rule="py/x", level="high", path="app/db.py", line=5):
    return {"number": number, "rule": {"id": rule, "security_severity_level": level},
            "most_recent_instance": {"location": {"path": path, "start_line": line}}}


class FakeClient:
    def __init__(self, analyses_seq=None, runs=None, instances=None, base_alerts=(), branch_alerts=(), error=False):
        self.analyses_seq = list(analyses_seq or [[]])
        self.runs = runs or []
        self.instances = instances or []
        self.base_alerts = list(base_alerts)
        self.branch_alerts = list(branch_alerts)
        self.error = error

    def list_analyses(self, repo, ref=None):
        if self.error:
            raise GitHubError("boom", 500)
        return self.analyses_seq.pop(0) if len(self.analyses_seq) > 1 else self.analyses_seq[0]

    def list_workflow_runs(self, repo, head_sha):
        return self.runs

    def list_alert_instances(self, repo, number, ref=None):
        return self.instances

    def list_alerts(self, repo, state=None, ref=None):
        return self.base_alerts if ref == "refs/heads/main" else self.branch_alerts


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.now += s


def verifier(client, timeout=100):
    clock = FakeClock()
    return CodeQLVerifier(client, timeout_s=timeout, poll_s=20, sleep=clock.sleep, clock=clock)


def test_wait_succeeds_after_polling():
    client = FakeClient(analyses_seq=[[], [], [{"id": 5, "commit_sha": SHA}]])
    assert verifier(client).wait_for_analysis("o/r", BRANCH, SHA).status is CheckStatus.PASSED


def test_wait_times_out_as_error():
    result = verifier(FakeClient(), timeout=60).wait_for_analysis("o/r", BRANCH, SHA)
    assert result.status is CheckStatus.ERROR
    assert "after 60s" in result.details


def test_wait_failed_workflow_is_error():
    runs = [{"id": 9, "name": "CodeQL", "status": "completed", "conclusion": "failure"}]
    result = verifier(FakeClient(runs=runs)).wait_for_analysis("o/r", BRANCH, SHA)
    assert result.status is CheckStatus.ERROR


def test_wait_ignores_runs_on_other_branches():
    runs = [{"id": 9, "name": "CodeQL", "status": "completed", "conclusion": "failure", "head_branch": "main"}]
    client = FakeClient(analyses_seq=[[{"id": 5, "commit_sha": SHA}]], runs=runs)
    assert verifier(client).wait_for_analysis("o/r", BRANCH, SHA).status is CheckStatus.PASSED


def test_wait_api_error_is_error():
    assert verifier(FakeClient(error=True)).wait_for_analysis("o/r", BRANCH, SHA).status is CheckStatus.ERROR


def test_alert_still_open_fails():
    client = FakeClient(instances=[{"state": "open", "location": {"path": "app/db.py", "start_line": 19}}])
    result = verifier(client).check_alert_resolved("o/r", 1, BRANCH)
    assert result.status is CheckStatus.FAILED


def test_alert_fixed_passes():
    client = FakeClient(instances=[{"state": "fixed"}])
    assert verifier(client).check_alert_resolved("o/r", 1, BRANCH).status is CheckStatus.PASSED


def test_new_medium_alert_fails():
    client = FakeClient(base_alerts=[alert(1)], branch_alerts=[alert(1), alert(7, "py/path-injection", "medium")])
    result, new = verifier(client).check_no_new_alerts("o/r", "refs/heads/main", BRANCH)
    assert result.status is CheckStatus.FAILED
    assert [a.number for a in new] == [7]


def test_new_low_or_quality_alert_ignored():
    client = FakeClient(base_alerts=[], branch_alerts=[alert(8, level="low"), alert(9, level=None)])
    result, new = verifier(client).check_no_new_alerts("o/r", "refs/heads/main", BRANCH)
    assert result.status is CheckStatus.PASSED
    assert new == []


def test_codeql_api_errors_are_errors():
    class Down(FakeClient):
        def list_alert_instances(self, repo, number, ref=None):
            raise GitHubError("boom", 500)

        def list_alerts(self, repo, state=None, ref=None):
            raise GitHubError("boom", 500)

    v = verifier(Down())
    assert v.check_alert_resolved("o/r", 1, BRANCH).status is CheckStatus.ERROR
    assert v.check_no_new_alerts("o/r", "refs/heads/main", BRANCH)[0].status is CheckStatus.ERROR


def test_unknown_severity_is_error():
    client = FakeClient(branch_alerts=[alert(5, level="severe")])
    assert verifier(client).check_no_new_alerts("o/r", "refs/heads/main", BRANCH)[0].status is CheckStatus.ERROR


def test_missing_instance_counts_as_resolved():
    result = verifier(FakeClient()).check_alert_resolved("o/r", 1, BRANCH)
    assert result.status is CheckStatus.PASSED and "not present" in result.details
