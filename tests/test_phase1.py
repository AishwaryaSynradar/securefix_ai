import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.github.client import GitHubClient, GitHubError
from securefix.github.urls import GitHubUrlError, parse_github_repo_url
from securefix.store import HistoryStore, load_sql, reconcile, record_run
from test_api import H, make_settings, wire

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "codeql_alert_sqli.json").read_text(encoding="utf-8"))


def test_github_url_rules():
    assert parse_github_repo_url("https://github.com/o/r") == "o/r"
    for bad in ("http://github.com/o/r", "https://evil.test/o/r", "https://github.com/o/r/extra",
                "https://user@github.com/o/r", "https://github.com:8443/o/r", "https://github.com/o/r?x=1",
                "https://github.com/o/r#frag"):
        with pytest.raises(GitHubUrlError):
            parse_github_repo_url(bad)


def test_github_client_keeps_certificate_checks():
    client = GitHubClient("token", max_retries=0)
    assert client.session.verify is True


def test_redirect_to_other_host_is_rejected(monkeypatch):
    client = GitHubClient("token", max_retries=0)

    class Resp:
        status_code = 302
        headers = {"Location": "https://evil.test/steal"}
        text = ""

    monkeypatch.setattr(client.session, "request", lambda *a, **k: Resp())
    with pytest.raises(GitHubError, match="unexpected host"):
        client._request("GET", "/repos/o/r")


def test_sql_file_has_unique_operation_keys():
    init, queries = load_sql()
    text = "\n".join(init)
    assert "UNIQUE KEY uq_runs_operation" in text
    assert "ON DUPLICATE KEY UPDATE" in queries["upsert_run"]


class FakeGH:
    def __init__(self):
        self.alert = FIXTURE

    def list_alerts(self, repo, ref=None):
        return [self.alert]

    def list_analyses(self, repo, ref=None):
        return [{"id": 9, "ref": ref or "refs/heads/main", "commit_sha": "abc"}]

    def get_repository(self, repo):
        return {"visibility": "public", "private": False, "default_branch": "main", "permissions": {"pull": True}}

    def list_branches(self, repo):
        return ["main", "dev"]


def app_for(tmp_path, monkeypatch, gh=None):
    settings = make_settings(tmp_path)
    monkeypatch.setattr("securefix.cli._github", lambda s: gh or FakeGH())
    return TestClient(create_app(settings), base_url="http://127.0.0.1"), settings


def test_sources_retrieval_and_read_only_repo(tmp_path, monkeypatch):
    client, settings = app_for(tmp_path, monkeypatch)
    sources = client.get("/api/sources").json()
    assert sources["sources"][0]["available"] is True
    assert next(item for item in sources["sources"] if item["id"] == "provider")["available"] is False
    assert next(item for item in sources["sources"] if item["id"] == "local")["available"] is False
    assert next(item for item in sources["sources"] if item["id"] == "archive")["available"] is False
    bad = client.post("/api/sources/github", json={"url": "https://gitlab.com/o/r", "branch": "main"}, headers=H)
    assert bad.status_code == 400
    connected = client.post("/api/sources/github",
                            json={"url": "https://github.com/other/repo", "branch": "main"}, headers=H)
    assert connected.status_code == 200 and connected.json()["read_only"] is True
    assert "ghsecret" not in connected.text
    session = client.post("/api/retrievals", json={}, headers=H).json()
    assert session["securefix_started_scan"] is False
    assert session["label"] == "GitHub CodeQL analysis detected"
    assert "Scan completed" not in json.dumps(session)
    finding = session["findings"][0]
    assert finding["repo"] == "other/repo" and finding["alert_number"] == 1
    assert finding["instance_ref"] == "refs/heads/main" and finding["analysis_id"] == 9
    assert finding["session_id"] == session["session_id"]
    assert session["persistence"] == "incomplete"
    refused = client.post("/api/runs/confirm",
                          json={"repo": "other/repo", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert refused.status_code == 403
    history = client.get("/api/history")
    assert history.status_code == 503 and history.json()["database"] == "unavailable"
    assert (settings.retrievals_dir / session["session_id"] / "persistence.json").exists()


def test_confirmation_is_bound(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    wire(monkeypatch, settings)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    assert client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1],
                                          "confirmation_id": "missing"}, headers=H).status_code == 403
    confirmed = client.post("/api/runs/confirm",
                            json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H).json()
    mismatch = client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [2],
                                              "confirmation_id": confirmed["confirmation_id"]}, headers=H)
    assert mismatch.status_code == 403
    wrong_repo = client.post("/api/runs/confirm",
                             json={"repo": "other/repo", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert wrong_repo.status_code == 403


def test_saved_validation_statuses_still_load(tmp_path):
    client = TestClient(create_app(make_settings(tmp_path)), base_url="http://127.0.0.1")
    folder = tmp_path / "oldrun"
    folder.mkdir()
    (folder / "summary.json").write_text(json.dumps([{"alert": 1, "final_status": "FAILED"}]), encoding="utf-8")
    (folder / "alert-1.json").write_text(json.dumps({
        "repo": "o/r", "attempts": [{"validation_report": {"checks": [
            {"name": "policy", "status": "PASSED"}, {"name": "ruff", "status": "SKIPPED"},
            {"name": "tests", "status": "ERROR"}, {"name": "compile", "status": "FAILED"}]}}]
    }), encoding="utf-8")
    record = client.get("/api/runs/oldrun/alerts/1").json()
    statuses = [c["status"] for c in record["attempts"][0]["validation_report"]["checks"]]
    assert statuses == ["PASSED", "SKIPPED", "ERROR", "FAILED"]


class MemoryConn:
    def __init__(self, db):
        self.db = db

    def cursor(self):
        return self

    def execute(self, sql, params=()):
        self.sql, self.params = sql, params
        if sql.startswith("SELECT 1"):
            self._rows = [(1,)]
            self.description = [("1",)]
        elif "INSERT INTO remediation_runs" in sql:
            self.db["runs"][params[0]] = params
        elif "INSERT INTO retrieval_sessions" in sql:
            self.db["retrievals"][params[0]] = params
        elif "INSERT INTO findings" in sql:
            self.db["findings"][(params[0], params[1])] = params
        elif "INSERT INTO write_failures" in sql:
            self.db["failures"][params[0]] = params

    def fetchall(self):
        return getattr(self, "_rows", [])

    def commit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_reconcile_is_idempotent(tmp_path):
    settings = make_settings(tmp_path)
    settings = settings.__class__(**{**settings.__dict__, "mysql_host": "db", "mysql_user": "u", "mysql_database": "s"})
    folder = tmp_path / "run1"
    folder.mkdir()
    (folder / "summary.json").write_text("[]", encoding="utf-8")
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "run:run1", "kind": "run", "error": "down", "reconciled": False}), encoding="utf-8")
    db = {"runs": {}, "retrievals": {}, "findings": {}, "failures": {}}
    store = HistoryStore(settings, connect=lambda: MemoryConn(db))
    store.available = lambda: True
    store.initialize = lambda: None
    assert reconcile(settings, store) == 1
    assert reconcile(settings, store) == 0
    assert list(db["runs"]) == ["run1"]


def test_connection_requires_configured_mysql(tmp_path):
    from securefix.db import get_connection
    from securefix.store import DatabaseUnavailable

    with pytest.raises(DatabaseUnavailable, match="not configured"):
        get_connection(make_settings(tmp_path))


def test_record_run_marks_incomplete_without_mysql(tmp_path):
    settings = make_settings(tmp_path)
    result = record_run(settings, "abc", "o/r", "refs/heads/main")
    assert result["persistence"] == "incomplete"
    saved = json.loads((tmp_path / "abc" / "persistence.json").read_text(encoding="utf-8"))
    assert saved["reconciled"] is False
