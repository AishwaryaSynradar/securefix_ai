import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.github.client import GitHubClient, GitHubError
from securefix.github.urls import GitHubUrlError, parse_github_repo_url
from securefix.store import HistoryStore, load_sql, reconcile, record_run
from test_api import H, make_settings, wire
from test_repositories import enable_memory_mysql, mysql_settings
from view_support import connected_app

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "codeql_alert_sqli.json").read_text(encoding="utf-8"))


def test_github_url_rules():
    assert parse_github_repo_url("https://github.com/o/r") == "o/r"
    assert parse_github_repo_url("o/r") == "o/r"
    assert parse_github_repo_url("o/r.git") == "o/r"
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


def test_tarball_redirect_to_codeload_omits_token(monkeypatch):
    client = GitHubClient("secret-token", max_retries=0)
    calls = []

    class Resp:
        def __init__(self, status, headers=None, content=b""):
            self.status_code = status
            self.headers = headers or {}
            self.content = content
            self.text = ""

    def fake(method, url, headers=None, timeout=None, allow_redirects=None, **kwargs):
        calls.append((url, headers or {}))
        if url.startswith("https://api.github.com/"):
            return Resp(302, {"Location": "https://codeload.github.com/o/r/legacy.tar.gz/sha"})
        return Resp(200, content=b"archive")

    monkeypatch.setattr(client.session, "request", fake)
    resp = client._request("GET", "/repos/o/r/tarball/sha")
    assert resp.content == b"archive"
    assert calls[1][0] == "https://codeload.github.com/o/r/legacy.tar.gz/sha"
    assert calls[1][1].get("Authorization") is None


def test_archive_redirect_must_stay_https(monkeypatch):
    client = GitHubClient("token", max_retries=0)

    class Resp:
        status_code = 302
        headers = {"Location": "http://codeload.github.com/o/r/legacy.tar.gz/sha"}
        text = ""

    monkeypatch.setattr(client.session, "request", lambda *a, **k: Resp())
    with pytest.raises(GitHubError, match="unexpected host"):
        client._request("GET", "/repos/o/r/tarball/sha")


def test_sql_file_has_unique_operation_keys():
    init, queries = load_sql()
    text = "\n".join(init)
    assert "UNIQUE KEY uq_runs_operation" in text
    assert "ON DUPLICATE KEY UPDATE" in queries["upsert_run"]
    assert "CREATE TABLE IF NOT EXISTS app_settings" in text
    assert "list_sources" in queries and "insert_source" in queries and "upsert_setting" in queries
    assert "fixing_branch VARCHAR(255) NULL" in text
    assert "fixing_branch" in queries["list_sources"]
    assert "fixing_branch" in queries["get_source"]
    assert "fixing_branch" in queries["get_source_by_repo"]
    assert "fixing_branch" in queries["insert_source"]
    assert "fixing_branch" in queries["update_source"]
    assert "fixing_branch" not in queries["mark_source_validated"]
    assert queries["add_fixing_branch"] == "ALTER TABLE sources ADD COLUMN fixing_branch VARCHAR(255) NULL"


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
    unavailable = client.get("/api/sources")
    assert unavailable.status_code == 503
    refused_connect = client.post("/api/sources/github",
                                  json={"url": "https://github.com/other/repo", "branch": "main"}, headers=H)
    assert refused_connect.status_code == 503
    assert "persistence" not in refused_connect.json()
    settings = mysql_settings(tmp_path)
    monkeypatch.setattr("securefix.cli._github", lambda s: FakeGH())
    enable_memory_mysql(monkeypatch)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    sources = client.get("/api/sources").json()
    assert sources["sources"][0]["available"] is True
    assert next(item for item in sources["sources"] if item["id"] == "provider")["available"] is False
    assert next(item for item in sources["sources"] if item["id"] == "local")["available"] is False
    assert next(item for item in sources["sources"] if item["id"] == "archive")["available"] is False
    bad = client.post("/api/sources/github", json={"url": "https://gitlab.com/o/r", "branch": "main"}, headers=H)
    assert bad.status_code == 400
    connected = client.post("/api/sources/github", json={
        "url": "https://github.com/other/repo", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    assert connected.status_code == 200 and connected.json()["read_only"] is False
    assert connected.json()["authorized"] is True
    assert connected.json()["persistence"] == "complete"
    assert "ghsecret" not in connected.text
    session = client.post("/api/retrievals", json={}, headers=H).json()
    assert session["securefix_started_scan"] is False
    assert session["label"] == "GitHub CodeQL analysis detected"
    assert "Scan completed" not in json.dumps(session)
    finding = session["findings"][0]
    assert finding["repo"] == "other/repo" and finding["alert_number"] == 1
    assert finding["instance_ref"] == "refs/heads/main" and finding["analysis_id"] == 9
    assert finding["session_id"] == session["session_id"]
    refused = client.post("/api/runs/confirm",
                          json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert refused.status_code == 403
    history = client.get("/api/history")
    assert history.status_code == 200
    assert (settings.retrievals_dir / session["session_id"] / "session.json").exists()


def test_confirmation_is_bound(tmp_path, monkeypatch):
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch, wire)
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


def test_saved_validation_statuses_still_load(tmp_path, monkeypatch):
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch)
    folder = tmp_path / "oldrun"
    folder.mkdir()
    (folder / "summary.json").write_text(json.dumps([{"alert": 1, "final_status": "FAILED"}]), encoding="utf-8")
    (folder / "alert-1.json").write_text(json.dumps({
        "repo": "o/r", "attempts": [{"validation_report": {"checks": [
            {"name": "policy", "status": "PASSED"}, {"name": "ruff", "status": "SKIPPED"},
            {"name": "tests", "status": "ERROR"}, {"name": "compile", "status": "FAILED"}]}}]
    }), encoding="utf-8")
    (folder / "context-1.json").write_text(json.dumps({"repo": "o/r", "base_ref": "refs/heads/main"}), encoding="utf-8")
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


def test_missing_retrieval_is_404_and_github_failure_is_502(tmp_path, monkeypatch):
    client, _settings = app_for(tmp_path, monkeypatch)
    missing = client.get("/api/retrievals/latest")
    assert missing.status_code == 503

    connected, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch)
    missing = connected.get("/api/retrievals/latest")
    assert missing.status_code == 404
    assert missing.json()["detail"] == "No retrieval session yet."

    class Broken:
        def list_alerts(self, repo, ref=None):
            raise GitHubError("GitHub unavailable", 502)

    monkeypatch.setattr("securefix.cli._github", lambda s: Broken())
    failed = connected.post("/api/retrievals", json={}, headers=H)
    assert failed.status_code == 502
    assert failed.json()["detail"] == "GitHub unavailable"
    viewed = connected.get("/api/alerts")
    assert viewed.status_code == 404
    history = client.get("/api/history")
    assert history.status_code == 503


def test_history_returns_open_write_failures(tmp_path, monkeypatch):
    client, settings, db, _repo_id = connected_app(tmp_path, monkeypatch)
    folder = settings.retrievals_dir / "1"
    folder.mkdir(parents=True)
    (folder / "session.json").write_text(json.dumps({
        "session_id": "1", "repo": "o/r", "requested_ref": "refs/heads/main", "findings": [], "alert_count": 0,
    }), encoding="utf-8")
    db["failures"]["retrieval:1"] = {
        "operation_id": "retrieval:1", "kind": "retrieval", "artifact_path": "retrievals/1",
        "error_text": "MySQL is unavailable.", "reconciled": 0,
    }
    data = client.get("/api/history").json()
    assert data["open_failures"][0]["error_text"] == "MySQL is unavailable."
    page = client.get("/").text
    assert "failure.error_text" in page
    assert "open_failures" in page


def test_frontend_keeps_api_status_and_does_not_hide_source_errors():
    page = (Path(__file__).resolve().parents[1] / "securefix" / "web" / "index.html").read_text(encoding="utf-8")
    assert "err.status = res.status" in page
    assert "err.detail = data.detail" in page
    assert "if (e.status === 404) return null" in page
    assert 'api("/api/sources").catch(() => null)' not in page
    assert 'api("/api/retrievals/latest").catch(() => null)' not in page
    assert "HTTP ${err.status}" in page
