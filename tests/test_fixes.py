"""Regression tests for defects found in the backend review."""

# Read saved records.
import json

# Test framework.
import pytest

# CLI run loop.
from securefix import cli
# Progress calculation used by the dashboard.
from securefix.api import progress
# GitHub client and its error.
from securefix.github.client import GitHubClient, GitHubError
# Contracts.
from securefix.schemas import CheckName, CheckStatus, FixProposal
# Sandbox under test.
from securefix.validation.sandbox import LocalExecutor, Sandbox
# CodeQL verifier under test.
from securefix.validation.codeql_verify import CodeQLVerifier

# Shared fixture loader.
from conftest import load_fixture


# A one-line fix for app.py.
def proposal() -> FixProposal:
    # Minimal valid proposal.
    return FixProposal(alert_number=1, attempt=1, status="FIX_PROPOSED", files_changed=["app.py"],
                       # The change.
                       unified_diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-x = 1\n+x = 3\n y = 2\n",
                       # Required explanation.
                       explanation={"root_cause": "a", "change_summary": "b", "why_secure": "c",
                                    "functional_impact": "d"})


# Run the sandbox on a tiny repository.
def sandbox_checks(tmp_path, source: bytes, test: str) -> dict:
    # Source file.
    (tmp_path / "app.py").write_bytes(source)
    # Test file.
    (tmp_path / "test_app.py").write_text(test, encoding="utf-8")
    # Results by check name.
    return {c.name: c for c in Sandbox(LocalExecutor(), timeout_s=120).run_checks(tmp_path, proposal())}


# Target code must not see credentials.
def test_local_sandbox_hides_secrets(tmp_path, monkeypatch):
    # Fake secrets on the host.
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    # And the model key.
    monkeypatch.setenv("OPENAI_API_KEY", "fake-key")
    # Print what a child process sees.
    code = "import os; print(os.getenv('GITHUB_TOKEN'), os.getenv('OPENAI_API_KEY'))"
    # Run it in the local sandbox.
    out = LocalExecutor().run(["python", "-c", code], tmp_path, False, 60).stdout
    # Both are gone.
    assert out.split() == ["None", "None"]


# A CRLF file can be fixed and stays CRLF.
def test_crlf_file_is_fixed_and_keeps_endings(tmp_path):
    # Windows line endings.
    checks = sandbox_checks(tmp_path, b"x = 1\r\ny = 2\r\n", "def test_a():\n    assert True\n")
    # All four sandbox checks pass.
    assert [c.status for c in checks.values()] == [CheckStatus.PASSED] * 4, checks
    # Endings preserved.
    assert (tmp_path / "app.py").read_bytes() == b"x = 3\r\ny = 2\r\n"


# No passing baseline means the tests prove nothing.
def test_tests_check_needs_a_passing_baseline(tmp_path):
    # The test module cannot be imported.
    checks = sandbox_checks(tmp_path, b"x = 1\ny = 2\n", "import not_installed_pkg\n")
    # Must not be reported as passed.
    assert checks[CheckName.TESTS].status is CheckStatus.ERROR


# One unreadable alert does not stop the others.
def test_unreadable_alert_does_not_abort_run(tmp_path):
    # Client whose files are all missing.
    class Client:
        # No SARIF.
        def list_analyses(self, *a, **k):
            # Empty.
            return []

        # File read fails.
        def get_file(self, *a):
            # Not found.
            raise GitHubError("GET -> 404 ghsecret", 404)

    # Only the folder setting is used.
    class Settings:
        # Output folder.
        runs_dir = tmp_path
        # Secret that must be masked.
        github_token = "ghsecret"

    # A real alert payload, twice with different numbers.
    alert = load_fixture("codeql_alert_sqli.json")
    # Second alert.
    other = {**alert, "number": alert["number"] + 1}
    # The orchestrator is never reached.
    out = cli.run_alerts(Settings, Client(), None, "o/r", [alert, other], "run1")
    # Both were recorded.
    assert [s["final_status"] for s in json.loads((out / "summary.json").read_text())] == ["NEEDS_HUMAN_REVIEW"] * 2
    # The secret was not saved.
    assert not any("ghsecret" in p.read_text() for p in out.iterdir())
    # The dashboard shows the failed step.
    trace = (out / f"alert-{alert['number']}.trace.jsonl").read_text().splitlines()
    # First step failed.
    assert progress([json.loads(line) for line in trace], True)["steps"][0]["state"] == "failed"


# Fake HTTP response.
class Response:
    # Store the parts the client reads.
    def __init__(self, status, headers=None, text="", body=None):
        # Status, headers, text and JSON body.
        self.status_code, self.headers, self.text, self.body = status, headers or {}, text, body

    # Decoded body.
    def json(self):
        # As given.
        return self.body


# Client that returns queued responses and records waits.
def client_with(*responses):
    # Recorded waits.
    waits = []
    # Real client, fake transport.
    client = GitHubClient("t", sleep=waits.append)
    # Queue of answers.
    queue = list(responses)
    # Replace the network call.
    client.session.request = lambda *a, **k: queue.pop(0)
    # Client and waits.
    return client, waits


# Rate limits and temporary errors are retried.
def test_github_retries_rate_limit_and_server_errors():
    # Limited, then unavailable, then fine.
    client, waits = client_with(Response(429, {"retry-after": "2"}), Response(503), Response(200, body={"ok": 1}))
    # Succeeds.
    assert client.get_alert("o/r", 1) == {"ok": 1}
    # Waited as instructed, then backed off.
    assert waits == [2.0, 2.0]


# A permission error is explained and not retried; writes are not repeated on server errors.
@pytest.mark.parametrize("status,text", [(403, "blocked: check that GITHUB_TOKEN"), (503, "-> 503")])
def test_github_does_not_retry_unsafe_cases(status, text):
    # Only one response is queued, so a retry would crash.
    client, waits = client_with(Response(status))
    # Fails with a useful message.
    with pytest.raises(GitHubError, match=text):
        # A write.
        client.create_draft_pull("o/r", "h", "main", "t", "b")
    # No waiting.
    assert waits == []


# The rescan waits while a second CodeQL job is still running.
def test_rescan_waits_for_all_codeql_runs():
    # One analysis exists from the start; the run finishes on the second poll.
    states = iter(["in_progress", "completed"])

    # Fake client.
    class Client:
        # Analysis already uploaded.
        def list_analyses(self, repo, ref=None):
            # One result.
            return [{"id": 1, "commit_sha": "abc"}]

        # Workflow state changes.
        def list_workflow_runs(self, repo, sha):
            # Next state.
            return [{"name": "CodeQL", "status": next(states), "conclusion": "success"}]

    # Recorded waits.
    waits = []
    # Verifier with a fake sleep.
    result = CodeQLVerifier(Client(), sleep=waits.append).wait_for_analysis("o/r", "b", "abc")
    # Passed only after waiting once.
    assert result.status is CheckStatus.PASSED and len(waits) == 1
