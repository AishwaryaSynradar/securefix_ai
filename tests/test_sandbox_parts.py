"""Sandbox pieces: environment, Ruff, test comparison, reconstruction and definitions."""

import json
import os
import subprocess

import pytest

from securefix.agents.fix_agent import Edit, build_diff
from securefix.github.client import GitHubClient
from securefix.schemas import CheckName, CheckStatus, CodeSnippet
from securefix.validation.policy import DiffError, reconstruct, removed_definitions
from securefix.validation.runner import reconstruction_mismatch
from securefix.validation.sandbox import LINUX_ENV, WINDOWS_ENV, LocalExecutor, Sandbox, _parse_junit, sandbox_env

SECRETS = {"OPENAI_API_KEY": "sk-secret-value", "GITHUB_TOKEN": "github_pat_secret", "DB_PASSWORD": "hunter2hunter2",
           "APP_CREDENTIAL": "credential-value"}


@pytest.mark.parametrize("windows, allowed", [(True, WINDOWS_ENV), (False, LINUX_ENV)])
def test_env_allowlist_drops_secrets(windows, allowed):
    host = {**{k: f"value-{i}" for i, k in enumerate(allowed)}, **SECRETS, "SOMETHING_ELSE": "x"}
    env = sandbox_env(host, windows=windows)
    assert set(env) == {*allowed, "PYTHONDONTWRITEBYTECODE"}
    assert not set(env.values()) & set(SECRETS.values())


def test_env_drops_allowlisted_value_holding_a_secret():
    env = sandbox_env({"PATH": "/bin", "HOME": "/home/github_pat_secret", **SECRETS}, windows=False)
    assert env == {"PATH": "/bin", "PYTHONDONTWRITEBYTECODE": "1"}


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_windows_child_environment(tmp_path, monkeypatch):
    for k, v in SECRETS.items():
        monkeypatch.setenv(k, v)
    code = "import os, json; print(json.dumps(dict(os.environ)))"
    child = json.loads(LocalExecutor().run(["python", "-c", code], tmp_path, False, 30).stdout)
    assert not set(child) & set(SECRETS)
    assert not any(s in v for s in SECRETS.values() for v in child.values())
    assert "SYSTEMROOT" in child


class Output(LocalExecutor):
    def __init__(self, code, stdout):
        self.code, self.stdout = code, stdout

    def run(self, cmd, workdir, network, timeout_s):
        return subprocess.CompletedProcess(cmd, self.code, self.stdout, "")


@pytest.mark.parametrize("code, stdout", [(1, ""), (0, ""), (2, "[]"), (0, "{"), (0, "{}"), (0, "[1]"), (0, "[{}]")])
def test_ruff_errors_are_not_passes(tmp_path, code, stdout):
    assert Sandbox(Output(code, stdout))._ruff(tmp_path, ["a.py"]) is None


def test_ruff_matches_whole_path_components(tmp_path):
    rows = json.dumps([{"filename": "/w/myapp.py", "code": "F401", "message": "unused", "location": {"row": 3}}])
    details = {}
    counts = Sandbox(Output(0, rows))._ruff(tmp_path, ["app.py", "myapp.py"], details)
    assert counts == {("myapp.py", "F401"): 1}
    assert details[("myapp.py", "F401")] == ["line 3: unused"]


def small_repo(tmp_path, body, tests="from mod import value\ndef test_v():\n    assert value()\n", newline="\n"):
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "mod.py").write_bytes(body.replace("\n", newline).encode())
    (ws / "test_mod.py").write_text(tests, encoding="utf-8")
    return ws


def window(ws, start=1, end=None):
    lines = (ws / "mod.py").read_text(encoding="utf-8").splitlines()
    end = end or len(lines)
    return CodeSnippet(path="mod.py", start_line=start, end_line=end, content="\n".join(lines[start - 1:end]) + "\n")


def apply(ws, ctx, proposal, edits):
    files, diff = build_diff(ctx, [Edit(path="mod.py", original=o, replacement=r) for o, r in edits], ["mod.py"])
    p = proposal.model_copy(update={"files_changed": files, "unified_diff": diff})
    return diff, {c.name: c for c in Sandbox(LocalExecutor(), 120).run_checks(ws, p)}


SOURCE = "def value():\n    return 1\n\n\n" + "".join(f"v{i} = {i}\n" for i in range(40))


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_reconstruction_matches_sandbox_output(tmp_path, alert_context, fix_proposal, newline):
    ws = small_repo(tmp_path, SOURCE, newline=newline)
    ctx = alert_context.model_copy(update={"code_context": [window(ws, 1, 12), window(ws, 20, 32), window(ws, 38)]})
    diff, checks = apply(ws, ctx, fix_proposal, [
        ("    return 1", "    x = 1\n    return x"),
        ("v5 = 5", ""),
        ("v18 = 18", "v18 = -1"),
        ("v25 = 25", "v25 = 25\nextra1 = 1\nextra2 = 2"),
        ("v39 = 39", "v39 = 0"),
    ])
    assert all(c.status is CheckStatus.PASSED for c in checks.values()), checks
    assert diff.count("@@ -") >= 4
    assert reconstruction_mismatch(ctx, diff, ws) == ""
    raw = (ws / "mod.py").read_bytes()
    assert (b"\r\n" in raw) == (newline == "\r\n")


def test_reconstruction_rejects_wrong_source(alert_context, fix_proposal):
    with pytest.raises(DiffError):
        reconstruct(alert_context.code_context, fix_proposal.unified_diff.replace("def find_user", "def nope"))


def test_missing_ruff_is_error(tmp_path, alert_context, fix_proposal, monkeypatch):
    ws = small_repo(tmp_path, SOURCE)
    ctx = alert_context.model_copy(update={"code_context": [window(ws)]})
    monkeypatch.setattr(Sandbox, "_ruff", lambda self, *a, **k: None)
    _, checks = apply(ws, ctx, fix_proposal, [("    return 1", "    return 2")])
    assert checks[CheckName.RUFF].status is CheckStatus.ERROR


def test_offsetting_test_change_fails(tmp_path, alert_context, fix_proposal):
    tests = "from mod import value\n" + "".join(f"def test_{n}():\n    assert value() == {i}\n"
                                                for i, n in ((1, "one"), (2, "two")))
    ws = small_repo(tmp_path, SOURCE, tests)
    ctx = alert_context.model_copy(update={"code_context": [window(ws)]})
    _, checks = apply(ws, ctx, fix_proposal, [("    return 1", "    return 2")])
    assert checks[CheckName.TESTS].status is CheckStatus.FAILED and "test_one" in checks[CheckName.TESTS].details


def test_junit_outcomes(tmp_path):
    path = tmp_path / "j.xml"
    path.write_text('<testsuite tests="4" failures="1" errors="1" skipped="1"><testcase name="a"/>'
                    '<testcase name="b"><failure/></testcase><testcase name="c"><error/></testcase>'
                    '<testcase name="d"><skipped/></testcase></testsuite>')
    assert _parse_junit(path).outcomes == {"::a": "passed", "::b": "failed", "::c": "error", "::d": "skipped"}


def test_no_tests_does_not_block(tmp_path, alert_context, fix_proposal):
    ws = small_repo(tmp_path, SOURCE)
    (ws / "test_mod.py").unlink()
    ctx = alert_context.model_copy(update={"code_context": [window(ws)]})
    _, checks = apply(ws, ctx, fix_proposal, [("    return 1", "    return 2")])
    assert checks[CheckName.TESTS].status is CheckStatus.PASSED
    assert "no Python tests in this repository" in checks[CheckName.TESTS].details


def test_timeout_keeps_earlier_results(tmp_path, alert_context, fix_proposal):
    ws = small_repo(tmp_path, SOURCE)
    ctx = alert_context.model_copy(update={"code_context": [window(ws)]})
    _, diff = build_diff(ctx, [Edit(path="mod.py", original="    return 1", replacement="    return 2")], ["mod.py"])

    class Slow(LocalExecutor):
        def run(self, cmd, workdir, network, timeout_s):
            if "py_compile" in cmd:
                raise subprocess.TimeoutExpired(cmd, timeout_s)
            return super().run(cmd, workdir, network, timeout_s)

    p = fix_proposal.model_copy(update={"files_changed": ["mod.py"], "unified_diff": diff})
    checks = Sandbox(Slow(), 60).run_checks(ws, p)
    assert [(c.name, c.status) for c in checks] == [(CheckName.SANDBOX_APPLY, CheckStatus.PASSED),
                                                   (CheckName.COMPILE, CheckStatus.ERROR)]


def test_removed_definitions_uses_python_syntax():
    before = b'''# def ghost():
class C:
    def m(self):
        pass

@app.route("/x")
def x():
    return 1
'''
    after = b'class C:\n    pass\n\ndef x():\n    return 1\n'
    assert removed_definitions(before, after) == ["function C.m", "route /x"]
    assert removed_definitions(before, before.replace(b"return 1", b"return 2")) == []


def test_sandbox_reports_removed_function(tmp_path, alert_context, fix_proposal):
    ws = small_repo(tmp_path, SOURCE + "\ndef helper():\n    return 1\n")
    ctx = alert_context.model_copy(update={"code_context": [window(ws)]})
    _, checks = apply(ws, ctx, fix_proposal, [("def helper():\n    return 1", "")])
    assert checks[CheckName.POLICY].status is CheckStatus.FAILED and "helper" in checks[CheckName.POLICY].details


def test_commit_keeps_executable_mode(monkeypatch):
    gh = GitHubClient("t")
    sent = []

    def fake(method, path, **kw):
        sent.append((path, kw.get("json")))
        data = {"object": {"sha": "base"}} if "/ref/heads/" in path else \
            {"tree": {"sha": "base"}} if path.endswith("/commits/base") and method == "GET" else \
            {"tree": [{"path": "run.py", "mode": "100755"}]} if method == "GET" else {"sha": "new"}
        return type("R", (), {"json": lambda self: data})()

    monkeypatch.setattr(gh, "_request", fake)
    assert gh.commit_to_branch("o/r", "base", "b", {"run.py": "x", "a.py": "y"}, "m") == "new"
    modes = {e["path"]: e["mode"] for e in sent[3][1]["tree"]}
    assert modes == {"run.py": "100755", "a.py": "100644"}
    assert sent[-1] == ("/repos/o/r/git/refs/heads/b", {"sha": "new", "force": False})
