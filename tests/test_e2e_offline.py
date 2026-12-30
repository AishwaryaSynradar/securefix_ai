"""End-to-end without network: real agents (fake LLM), real policy + local sandbox on demo_target,
real orchestrator; GitHub and CodeQL are simulated."""

import importlib.util
import json
import shutil

import pytest

from securefix import cli
from securefix.agents import FixAgent, ReviewAgent
from securefix.orchestrator import Orchestrator
from securefix.schemas import CheckName, CheckResult, CheckStatus, FinalStatus
from securefix.validation.runner import ValidationRunner
from securefix.validation.sandbox import LocalExecutor, Sandbox

from conftest import (EXAMPLES, NEW_SQL, OLD_SQL, ROOT, FakeLLM, edit, llm_fix_output, llm_review_output,
                      llm_triage_output)

pytestmark = pytest.mark.skipif(
    not (importlib.util.find_spec("flask") and importlib.util.find_spec("yaml") and shutil.which("git")),
    reason="needs flask, pyyaml and git",
)

VULNERABLE = 'query = f"SELECT'


class SimulatedGitHub:
    def __init__(self):
        self.branches = {}
        self.heads = {}
        self.trees = {}
        self.restores = []
        self.prs = []

    def download_tree(self, repo, sha, dest):
        shutil.copytree(ROOT / "demo_target", dest, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
        return dest

    def _commit(self, branch, base_sha, files):
        assert self.heads.get(branch, base_sha) == base_sha
        sha = f"{len(self.trees) + 1:040d}"
        self.trees[sha] = self.branches[branch] = files
        self.heads[branch] = sha
        return sha

    def commit_to_branch(self, repo, base_sha, branch, files, message):
        return self._commit(branch, base_sha, {**self.trees.get(base_sha, {}), **files})

    def restore_branch(self, repo, branch, head_sha, source_sha, message):
        self.restores.append(head_sha)
        return self._commit(branch, head_sha, dict(self.trees.get(source_sha, {})))

    def create_draft_pull(self, repo, head, base, title, body):
        number = len(self.prs) + 1
        self.prs.append({"head": head, "base": base, "title": title, "body": body, "draft": True, "number": number,
                         "html_url": f"https://github.com/{repo}/pull/{number}"})
        return self.prs[-1]

    def find_open_pull(self, repo, head, base):
        return next((p for p in self.prs if p["head"] == head and p["base"] == base), None)

    def update_pull(self, repo, number, title, body):
        self.prs[number - 1].update(title=title, body=body)
        return self.prs[number - 1]


class SimulatedCodeQL:
    """Alert is resolved when the committed db.py no longer builds SQL from the f-string."""

    def __init__(self, github):
        self.github = github

    def wait_for_analysis(self, repo, branch, sha):
        return CheckResult(name=CheckName.CODEQL_RESCAN, status=CheckStatus.PASSED, details="simulated")

    def check_alert_resolved(self, repo, number, branch):
        still_open = VULNERABLE in self.github.branches[branch]["app/db.py"]
        return CheckResult(name=CheckName.ALERT_RESOLVED,
                           status=CheckStatus.FAILED if still_open else CheckStatus.PASSED,
                           details=f"alert #{number} still open" if still_open else "resolved")

    def check_no_new_alerts(self, repo, base_ref, branch):
        return CheckResult(name=CheckName.NO_NEW_ALERTS, status=CheckStatus.PASSED), []


def build(tmp_path, llm_review, llm_fix):
    gh = SimulatedGitHub()
    validator = ValidationRunner(gh, Sandbox(LocalExecutor(), timeout_s=120), SimulatedCodeQL(gh),
                                 tmp_path / "workspaces")
    orch = Orchestrator(ReviewAgent(llm_review, "review-model"), FixAgent(llm_fix, "fix-model"),
                        validator, gh, tmp_path / "runs")
    return orch, gh


def test_e2e_first_attempt_creates_draft_pr(tmp_path, alert_context):
    orch, gh = build(tmp_path, FakeLLM(llm_triage_output(), llm_review_output()), FakeLLM(llm_fix_output()))
    record = orch.run(alert_context)

    assert record.final_status is FinalStatus.PR_CREATED, record.status_reason
    report = record.attempts[0].validation_report
    assert all(c.status is CheckStatus.PASSED for c in report.checks), report.checks
    assert "conn.execute(query, (name,))" in gh.branches[report.branch]["app/db.py"]
    assert gh.prs[0]["base"] == "main"


def test_e2e_retry_after_ineffective_fix(tmp_path, alert_context):
    old = OLD_SQL.splitlines()[0]
    weak = edit(old, old.replace("{name}", "{name.replace(chr(39), '')}"), 18)
    llm_fix = FakeLLM(llm_fix_output(edits=[weak]), llm_fix_output())
    orch, gh = build(tmp_path, FakeLLM(llm_triage_output(), llm_review_output()), llm_fix)
    record = orch.run(alert_context)

    assert record.final_status is FinalStatus.PR_CREATED
    assert len(record.attempts) == 2
    assert list(gh.branches) == ["autofix"] and len(gh.prs) == 1
    first = record.attempts[0].validation_report
    assert gh.restores == [first.commit_sha]
    assert "conn.execute(query, (name,))" in gh.branches["autofix"]["app/db.py"]
    assert {c.name: c.status for c in first.checks}[CheckName.ALERT_RESOLVED] is CheckStatus.FAILED
    retry_prompt = json.loads(llm_fix.calls[1]["user"])
    assert retry_prompt["previous_attempts"][0]["failed_checks"][0]["name"] == "alert_resolved"


def test_e2e_retry_after_review_rejection(tmp_path, alert_context):
    first = edit(OLD_SQL, NEW_SQL.replace("(name,)", "[name]"), 18)
    reject = llm_review_output(decision="REJECTED", summary="Needs a tuple.", reasoning=None,
                               code_evidence=[{"path": "app/db.py", "code": "[name]", "reason": "Binding style."}],
                               issues=["app/db.py: pass the parameter as a tuple (name,)"])
    llm_fix = FakeLLM(llm_fix_output(edits=[first]), llm_fix_output())
    orch, gh = build(tmp_path, FakeLLM(llm_triage_output(), reject, llm_review_output()), llm_fix)
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.PR_CREATED, record.status_reason
    assert [a.review.decision.value for a in record.attempts] == ["REJECTED", "ACCEPTED"]
    assert "tuple" in json.loads(llm_fix.calls[1]["user"])["previous_attempts"][0]["review_feedback"]
    assert len(gh.prs) == 1


def test_e2e_false_positive_makes_no_changes(tmp_path, alert_context):
    fp = llm_triage_output(verdict="FALSE_POSITIVE", false_positive_reason="strict allow-list at db.py:18",
                           remediation_guidance=None)
    llm_fix = FakeLLM()
    orch, gh = build(tmp_path, FakeLLM(fp), llm_fix)
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.FALSE_POSITIVE
    assert llm_fix.calls == [] and gh.branches == {} and gh.prs == []


def test_cli_saves_context_and_keeps_existing_record(tmp_path, alert_context, monkeypatch):
    import dataclasses
    from securefix.config import load_settings
    settings = dataclasses.replace(load_settings(), runs_dir=tmp_path)
    builder = type("B", (), {"build": lambda self, *a: alert_context})
    monkeypatch.setattr(cli, "ContextBuilder", lambda *a, **k: builder())

    class Boom:
        def run(self, ctx):
            raise RuntimeError("x")

    out = cli.run_alerts(settings, None, Boom(), "o/r", [{"number": 1}], "r1")
    assert (out / "context-1.json").exists() and "Unexpected error: x" in (out / "alert-1.json").read_text()
    (out / "alert-1.json").write_text((out / "alert-1.json").read_text().replace("Unexpected error: x", "kept"))
    cli.run_alerts(settings, None, Boom(), "o/r", [{"number": 1}], "r1")
    assert "kept" in (out / "alert-1.json").read_text()


def test_cli_ui_reports_busy_port(capsys):
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert cli.main(["ui", "--port", str(port)]) == 2
    assert f"--port {port + 1}" in capsys.readouterr().err


def test_cli_triage_command(monkeypatch, capsys):
    monkeypatch.setattr(cli, "OpenAIJSONClient", lambda key: FakeLLM(llm_triage_output()))
    assert cli.main(["triage", "--context", str(EXAMPLES / "alert_context.json")]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "REAL_ISSUE"
