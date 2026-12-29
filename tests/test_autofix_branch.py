import dataclasses
import json

import pytest

from securefix import cli
from securefix.config import load_settings
from securefix.github import GitHubClient, GitHubError
from securefix.github.context import ContextBuilder
from securefix.schemas import CheckStatus
from securefix.validation.runner import FIX_PREFIX, UNDO_PREFIX, ValidationRunner, accepted_marker

from conftest import load_fixture
from test_context import DEMO, SHA, FakeGitHub as ContextGitHub
from test_validation_runner import FakeGitHub, FakeSandbox, FakeVerifier


def commit(sha, message):
    return {"sha": sha, "commit": {"message": message}}


class BranchGitHub(FakeGitHub):
    def __init__(self, base, head, status="ahead", commits=(), pull=None):
        super().__init__()
        self.refs = {"main": base, "autofix": head}
        self.diff = {"status": status, "commits": list(commits), "total_commits": len(commits)}
        self.pull = pull
        self.moves, self.restores = [], []

    def get_branch_sha(self, repo, branch):
        return self.refs[branch]

    def find_branch(self, repo, branch):
        return self.refs.get(branch)

    def find_open_pull(self, repo, head, base):
        assert (head, base) == ("autofix", "main")
        return self.pull

    def compare(self, repo, base, head):
        return self.diff

    def fast_forward(self, repo, branch, expected, sha):
        self.moves.append((branch, expected, sha))
        self.refs[branch] = sha

    def restore_branch(self, repo, branch, head_sha, source_sha, message):
        self.restores.append((head_sha, source_sha, message))
        return "restored"


class Watcher(FakeVerifier):
    def __init__(self, rescan=CheckStatus.PASSED):
        super().__init__(rescan=rescan)
        self.waited = []

    def wait_for_analysis(self, repo, branch, sha):
        self.waited.append((branch, sha))
        return super().wait_for_analysis(repo, branch, sha)


def prepare(tmp_path, gh, verifier=None):
    runner = ValidationRunner(gh, FakeSandbox(), verifier or Watcher(), tmp_path)
    alert = {"number": 1, "most_recent_instance": {"ref": "refs/heads/main", "commit_sha": gh.refs["main"]}}
    return runner, runner.prepare("o/r", alert, "run")


def test_missing_or_behind_branch_starts_from_main(tmp_path):
    assert prepare(tmp_path, BranchGitHub("m", None))[1] is None
    gh = BranchGitHub("m", "old", status="behind")
    assert prepare(tmp_path, gh)[1] is None
    assert gh.moves == [("autofix", "old", "m")]


def test_stacked_fix_reads_the_autofix_head(tmp_path):
    gh = BranchGitHub("m", "f1", commits=[commit("f1", f"{FIX_PREFIX}x")],
                      pull={"number": 2, "draft": True, "body": accepted_marker(3, "f1")})
    verifier = Watcher()
    assert prepare(tmp_path, gh, verifier)[1] == ("refs/heads/autofix", "f1")
    assert verifier.waited == [("autofix", "f1")]
    with pytest.raises(GitHubError, match="autofix unavailable"):
        prepare(tmp_path, gh, Watcher(CheckStatus.ERROR))


@pytest.mark.parametrize("gh, reason", [
    (BranchGitHub("m", "x", status="diverged"), "diverged"),
    (BranchGitHub("m", "x", commits=[commit("x", "my change")]), "not made by SecureFix"),
    (BranchGitHub("m", "x", commits=[commit("x", f"{FIX_PREFIX}x")]), "unaccepted change"),
    (BranchGitHub("m", "m", pull={"number": 2, "draft": False}), "not a draft"),
])
def test_unsafe_branch_is_refused(tmp_path, gh, reason):
    with pytest.raises(GitHubError, match=reason):
        prepare(tmp_path, gh)
    assert gh.moves == [] and gh.commits == []


def test_next_attempt_builds_on_the_restore_commit(tmp_path, alert_context, triage, fix_proposal):
    gh = BranchGitHub(alert_context.commit_sha, "u1", commits=[
        commit("f1", f"{FIX_PREFIX}x"), commit("u1", f"{UNDO_PREFIX}f1 (alert #4)")])
    runner = ValidationRunner(gh, FakeSandbox(), Watcher(), tmp_path)
    alert = {"number": alert_context.alert.number,
             "most_recent_instance": {"ref": "refs/heads/main", "commit_sha": alert_context.commit_sha}}
    assert runner.prepare("o/r", alert, alert_context.run_id) is None
    report = runner.validate(alert_context, triage, fix_proposal)
    assert gh.commits[0]["base"] == "u1"
    assert runner.undo(alert_context, report.commit_sha) == "restored"
    head, source, message = gh.restores[0]
    assert (head, source) == (report.commit_sha, "u1") and message.startswith(f"{UNDO_PREFIX}{report.commit_sha} ")
    runner.validate(alert_context, triage, fix_proposal)
    assert gh.commits[1]["base"] == "restored"


class StackedGitHub(ContextGitHub):
    def __init__(self, state="open"):
        super().__init__(analyses=[{"id": 20, "commit_sha": "f1", "created_at": "2026-12-28T12:00:00Z"}])
        instance = load_fixture("codeql_alert_sqli.json")["most_recent_instance"]
        self.instance = {**instance, "state": state, "commit_sha": "f1"}
        self.refs = set()

    def list_alert_instances(self, repo, number, ref=None):
        self.refs.add(ref)
        return [self.instance]

    def list_analyses(self, repo, ref=None):
        self.refs.add(ref)
        return self.analyses

    def get_file(self, repo, path, ref):
        assert ref == "f1"
        return (DEMO / path).read_text(encoding="utf-8")


def test_context_comes_from_autofix_and_keeps_main_as_base():
    gh = StackedGitHub()
    alert = load_fixture("codeql_alert_sqli.json")
    ctx = ContextBuilder(gh).build("o/r", alert, "run", ("refs/heads/autofix", "f1"))
    assert ctx.commit_sha == "f1" and ctx.base_ref == "refs/heads/main"
    assert gh.refs == {"refs/heads/autofix"} and ctx.data_flow
    assert alert["most_recent_instance"]["commit_sha"] == SHA


def test_alert_already_fixed_on_autofix_goes_to_a_person(tmp_path):
    settings = dataclasses.replace(load_settings(), runs_dir=tmp_path)
    validator = type("V", (), {"prepare": lambda self, *a: ("refs/heads/autofix", "f1")})()
    orch = type("O", (), {"validator": validator, "stopped": "",
                          "run": lambda self, ctx: pytest.fail("must not run")})()
    alert = load_fixture("codeql_alert_sqli.json")
    out = cli.run_alerts(settings, StackedGitHub("fixed"), orch, "o/r", [alert], "run")
    line = json.loads((out / "summary.json").read_text(encoding="utf-8"))[0]
    assert line["final_status"] == "NEEDS_HUMAN_REVIEW" and "already resolved on autofix" in line["reason"]


def fake_client(monkeypatch, responses):
    gh, sent = GitHubClient("t"), []

    def fake(method, path, **kw):
        sent.append((method, path, kw.get("json") or kw.get("params")))
        data = responses[(method, path.removeprefix("/repos/o/r"))]
        if isinstance(data, GitHubError):
            raise data
        return type("R", (), {"json": lambda self: data})()

    monkeypatch.setattr(gh, "_request", fake)
    return gh, sent


def test_client_creates_only_a_missing_branch_and_never_forces(monkeypatch):
    gh, sent = fake_client(monkeypatch, {
        ("GET", "/git/ref/heads/autofix"): GitHubError("404", 404),
        ("GET", "/git/commits/m"): {"tree": {"sha": "t"}},
        ("GET", "/git/trees/t"): {"tree": []},
        ("POST", "/git/trees"): {"sha": "t2"},
        ("POST", "/git/commits"): {"sha": "c"},
        ("POST", "/git/refs"): {},
    })
    assert gh.commit_to_branch("o/r", "m", "autofix", {"a.py": "x"}, "msg") == "c"
    assert sent[-1][2] == {"ref": "refs/heads/autofix", "sha": "c"}

    gh, sent = fake_client(monkeypatch, {
        ("GET", "/git/ref/heads/autofix"): {"object": {"sha": "c"}},
        ("GET", "/git/commits/m"): {"tree": {"sha": "t"}},
        ("POST", "/git/commits"): {"sha": "u"},
        ("PATCH", "/git/refs/heads/autofix"): {},
    })
    with pytest.raises(GitHubError, match="moved"):
        gh.commit_to_branch("o/r", "m", "autofix", {"a.py": "x"}, "msg")
    assert gh.restore_branch("o/r", "autofix", "c", "m", "undo") == "u"
    assert sent[2][2] == {"message": "undo", "tree": "t", "parents": ["c"]}
    assert sent[-1][2] == {"sha": "u", "force": False}


def test_client_finds_and_updates_the_open_pull_request(monkeypatch):
    gh, sent = fake_client(monkeypatch, {("GET", "/pulls"): [{"number": 4}], ("PATCH", "/pulls/4"): {"number": 4}})
    assert gh.find_open_pull("o/r", "autofix", "main") == {"number": 4}
    assert sent[0][2] == {"state": "open", "head": "o:autofix", "base": "main"}
    gh.update_pull("o/r", 4, "t", "b")
    assert sent[1][2] == {"title": "t", "body": "b"}
