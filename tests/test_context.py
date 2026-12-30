from securefix.github import GitHubError
from securefix.github.context import ContextBuilder, _related_lines, _windows, cwe_from_tags

from conftest import ROOT, load_fixture

DEMO = ROOT / "demo_target"
SHA = "0123456789abcdef0123456789abcdef01234567"


class FakeGitHub:
    def __init__(self, analyses=None, sarif=None, sarif_error=False):
        self.analyses = analyses if analyses is not None else [
            {"id": 11, "commit_sha": SHA, "created_at": "2026-12-28T10:00:00Z"},
            {"id": 12, "commit_sha": SHA, "created_at": "2026-12-28T11:00:00Z"},
            {"id": 13, "commit_sha": "other", "created_at": "2026-12-28T12:00:00Z"},
        ]
        self.sarif = sarif if sarif is not None else load_fixture("sarif_sqli.json")
        self.sarif_error = sarif_error
        self.sarif_requested = None

    def list_analyses(self, repo, ref=None):
        return self.analyses

    def get_analysis_sarif(self, repo, analysis_id):
        if self.sarif_error:
            raise GitHubError("404", 404)
        self.sarif_requested = analysis_id
        return self.sarif

    def get_file(self, repo, path, ref):
        assert ref == SHA
        return (DEMO / path).read_text(encoding="utf-8")


def test_cwe_from_tags():
    assert cwe_from_tags(["security", "external/cwe/cwe-089", "external/cwe/cwe-22"]) == ["CWE-89", "CWE-22"]


def test_build_context_with_data_flow():
    gh = FakeGitHub()
    ctx = ContextBuilder(gh).build("o/demo", load_fixture("codeql_alert_sqli.json"), "run-1")

    assert gh.sarif_requested == 12  # latest analysis for the alert's commit
    assert ctx.alert.rule_id == "py/sql-injection"
    assert ctx.alert.cwe == ["CWE-89"]
    assert ctx.base_ref == "refs/heads/main"
    assert [s.kind for s in ctx.data_flow] == ["source", "step", "step", "sink"]
    assert ctx.data_flow[0].path == "app/routes.py"
    assert "request.args.get" in ctx.data_flow[0].snippet
    assert "conn.execute(query)" in ctx.data_flow[-1].snippet
    assert {s.path for s in ctx.code_context} == {"app/db.py", "app/routes.py"}
    assert ctx.context_truncated is False


def test_build_context_without_sarif_falls_back():
    gh = FakeGitHub(sarif_error=True)
    ctx = ContextBuilder(gh).build("o/demo", load_fixture("codeql_alert_sqli.json"), "run-1")
    assert ctx.data_flow == []
    assert [s.path for s in ctx.code_context] == ["app/db.py"]


def test_windowed_file_is_marked_truncated():
    assert _windows({500}, total=1000, window=15, max_lines=200)[1] is True


def test_windows_truncate_large_files():
    ranges, truncated = _windows({10, 500}, total=1000, window=5, max_lines=15)
    assert truncated is True
    assert sum(len(r) for r in ranges) <= 15


def test_related_lines_include_imports_and_function():
    content = ["import os", "", "def query(name):", "    return name", "", "def other():", "    return 1"]
    extra = _related_lines("app/db.py", content, {4})
    assert 1 in extra and 3 in extra and 4 not in extra
