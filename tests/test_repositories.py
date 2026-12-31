import copy
import json
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.store import HistoryStore
from test_api import H, make_settings, start_run, wait, wire

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "codeql_alert_sqli.json").read_text(encoding="utf-8"))
SOURCE_COLUMNS = (
    "id", "repo", "url", "visibility", "branch", "fixing_branch", "github_token", "github_api_url",
    "default_branch", "validation_status", "validated_at", "updated_at",
)


def empty_db():
    return {
        "columns": set(SOURCE_COLUMNS),
        "sources": {},
        "next_id": 1,
        "settings": {},
        "retrievals": {},
        "findings": {},
        "runs": {},
        "failures": {},
        "alters": [],
    }


class MemoryConn:
    def __init__(self, db):
        self.db = db
        self.snapshot = copy.deepcopy(db)
        self._rows = []
        self.description = []

    def cursor(self):
        return self

    def execute(self, sql, params=()):
        text = " ".join(sql.split())
        if text.startswith("SELECT 1"):
            self._rows = [(1,)]
            self.description = [("1",)]
            return
        if text.startswith("CREATE TABLE"):
            return
        if text.startswith("SHOW COLUMNS FROM sources"):
            self.description = [("Field",)]
            self._rows = [(name,) for name in sorted(self.db["columns"])]
            return
        if text.startswith("ALTER TABLE sources ADD COLUMN"):
            name = text.split("ADD COLUMN ", 1)[1].split()[0]
            self.db["columns"].add(name)
            self.db["alters"].append(name)
            if name == "id":
                rows = sorted(self.db["sources"].values(), key=lambda item: item["repo"])
                for index, row in enumerate(rows, start=1):
                    row["id"] = index
                self.db["next_id"] = len(self.db["sources"]) + 1
            return
        if text.startswith("INSERT INTO sources"):
            repo = params[0]
            if any(row["repo"] == repo for row in self.db["sources"].values()):
                raise RuntimeError("Duplicate entry")
            row_id = self.db["next_id"]
            self.db["next_id"] += 1
            self.db["sources"][row_id] = {
                "id": row_id, "repo": repo, "url": params[1], "visibility": params[2],
                "branch": params[3], "fixing_branch": params[4], "github_token": params[5],
                "github_api_url": params[6], "default_branch": params[7],
                "validation_status": params[8], "validated_at": params[9], "operation_id": params[10],
                "updated_at": "2026-01-01",
            }
            return
        if text.startswith("UPDATE sources SET url") and "branch" not in text:
            row = self.db["sources"].get(params[4])
            if row:
                row.update(url=params[0], visibility=params[1],
                           validation_status=params[2], validated_at=params[3])
            return
        if text.startswith("UPDATE sources"):
            row = self.db["sources"].get(params[9])
            if row:
                row.update(url=params[0], visibility=params[1], branch=params[2], fixing_branch=params[3],
                           github_token=params[4], github_api_url=params[5], default_branch=params[6],
                           validation_status=params[7], validated_at=params[8])
            return
        if text.startswith("DELETE FROM sources"):
            self.db["sources"].pop(params[0], None)
            return
        if text.startswith("INSERT INTO app_settings"):
            self.db["settings"][params[0]] = params[1]
            return
        if text.startswith("DELETE FROM findings"):
            self.db["findings"] = {key: row for key, row in self.db["findings"].items() if row.get("repo") != params[0]}
            return
        if text.startswith("DELETE FROM retrieval_sessions"):
            kept = {key: row for key, row in self.db["retrievals"].items() if row.get("repo") != params[0]}
            self.db["retrievals"] = kept
            return
        if text.startswith("DELETE FROM remediation_runs"):
            self.db["runs"] = {key: row for key, row in self.db["runs"].items() if row.get("repo") != params[0]}
            return
        if "INSERT INTO retrieval_sessions" in text:
            self.db["retrievals"][params[0]] = {
                "session_id": params[0], "operation_id": params[1], "repo": params[2],
                "requested_ref": params[3], "status": params[4], "analysis_id": params[5],
                "artifact_path": params[6], "persistence_complete": params[7], "created_at": "2026-01-01",
            }
            return
        if "INSERT INTO findings" in text:
            self.db["findings"][(params[0], params[1])] = {
                "session_id": params[0], "alert_number": params[1], "repo": params[2],
                "instance_ref": params[3], "analysis_id": params[4], "operation_id": params[5],
            }
            return
        if "INSERT INTO remediation_runs" in text:
            self.db["runs"][params[0]] = {
                "run_id": params[0], "operation_id": params[1], "repo": params[2],
                "ref_name": params[3], "json_path": params[4], "persistence_complete": params[5],
                "created_at": "2026-01-01",
            }
            return
        if "INSERT INTO write_failures" in text:
            self.db["failures"][params[0]] = {
                "operation_id": params[0], "kind": params[1], "artifact_path": params[2],
                "error_text": params[3], "reconciled": 0,
            }
            return
        if text.startswith("UPDATE write_failures SET reconciled"):
            if params[0] in self.db["failures"]:
                self.db["failures"][params[0]]["reconciled"] = 1
            return
        if "FROM sources" in text and "WHERE id" in text:
            self.description = [(key,) for key in SOURCE_COLUMNS]
            row = self.db["sources"].get(params[0])
            self._rows = [] if not row else [tuple(row.get(key) for key in SOURCE_COLUMNS)]
            return
        if "FROM sources" in text and "WHERE repo" in text:
            self.description = [(key,) for key in SOURCE_COLUMNS]
            row = next((item for item in self.db["sources"].values() if item["repo"] == params[0]), None)
            self._rows = [] if not row else [tuple(row.get(key) for key in SOURCE_COLUMNS)]
            return
        if "FROM sources" in text:
            self.description = [(key,) for key in SOURCE_COLUMNS]
            rows = sorted(self.db["sources"].values(), key=lambda item: item["repo"])
            self._rows = [tuple(row.get(key) for key in SOURCE_COLUMNS) for row in rows]
            return
        if "FROM app_settings" in text:
            self.description = [("setting_value",)]
            value = self.db["settings"].get(params[0])
            self._rows = [] if value is None else [(value,)]
            return
        if "FROM retrieval_sessions" in text:
            keys = ("session_id", "repo", "requested_ref", "status", "analysis_id",
                    "artifact_path", "persistence_complete", "created_at")
            self.description = [(key,) for key in keys]
            self._rows = [tuple(row.get(key) for key in keys) for row in self.db["retrievals"].values()]
            return
        if "FROM findings" in text:
            keys = ("session_id", "alert_number", "repo", "instance_ref", "analysis_id", "operation_id")
            self.description = [(key,) for key in keys]
            self._rows = [tuple(row[key] for key in keys) for row in self.db["findings"].values()]
            return
        if "FROM write_failures" in text and "reconciled = 0" in text:
            self.description = [("operation_id",), ("kind",), ("artifact_path",), ("error_text",)]
            self._rows = [(row["operation_id"], row["kind"], row["artifact_path"], row["error_text"])
                          for row in self.db["failures"].values() if not row["reconciled"]]
            return
        if "FROM write_failures" in text:
            keys = ("operation_id", "kind", "artifact_path", "error_text", "reconciled")
            self.description = [(key,) for key in keys]
            self._rows = [tuple(row[key] for key in keys) for row in self.db["failures"].values()]
            return
        if "FROM remediation_runs" in text:
            keys = ("run_id", "repo", "ref_name", "json_path", "persistence_complete", "created_at")
            self.description = [(key,) for key in keys]
            self._rows = [tuple(row.get(key) for key in keys) for row in self.db["runs"].values()]
            return
        self._rows = []
        self.description = []

    def fetchall(self):
        return self._rows

    def commit(self):
        self.snapshot = copy.deepcopy(self.db)

    def rollback(self):
        self.db.clear()
        self.db.update(copy.deepcopy(self.snapshot))

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def enable_memory_mysql(monkeypatch, db=None):
    db = db or empty_db()

    def factory(settings, connect=None):
        return HistoryStore(settings, connect=lambda: MemoryConn(db))

    monkeypatch.setattr("securefix.api.HistoryStore", factory)
    monkeypatch.setattr("securefix.store.HistoryStore", factory)
    return db


class FakeGH:
    def __init__(self):
        self.alert = FIXTURE
        self.calls = []

    def list_alerts(self, repo, ref=None):
        self.calls.append(("alerts", repo, ref))
        return [self.alert]

    def list_analyses(self, repo, ref=None):
        return [{"id": 9, "ref": ref or "refs/heads/main", "commit_sha": "abc"}]

    def get_repository(self, repo):
        self.calls.append(("repo", repo))
        return {"visibility": "public", "private": False, "default_branch": "main", "permissions": {"pull": True}}

    def list_branches(self, repo):
        return ["main", "dev"]


def mysql_settings(tmp_path):
    settings = make_settings(tmp_path)
    return settings.__class__(**{**settings.__dict__, "mysql_host": "db", "mysql_user": "u", "mysql_database": "s"})


def app_for(tmp_path, monkeypatch, db=None, gh=None):
    settings = mysql_settings(tmp_path)
    github = gh or FakeGH()
    monkeypatch.setattr("securefix.cli._github", lambda s: github)
    db = enable_memory_mysql(monkeypatch, db)
    return TestClient(create_app(settings), base_url="http://127.0.0.1"), settings, db, github


def default_fixing_branch(branch="main"):
    name = (branch or "main").removeprefix("refs/heads/")
    return "dev" if name != "dev" else "main"


def add(client, url="https://github.com/o/r", branch="main", fixing_branch=None):
    fixing_branch = default_fixing_branch(branch) if fixing_branch is None else fixing_branch
    return client.post("/api/repositories", json={
        "url": url, "branch": branch, "fixing_branch": fixing_branch,
    }, headers=H)


def test_add_list_get_update_select_and_delete(tmp_path, monkeypatch):
    client, settings, db, _gh = app_for(tmp_path, monkeypatch)
    created = add(client)
    assert created.status_code == 200
    body = created.json()
    assert body["repo"] == "o/r" and body["branch"] == "refs/heads/main"
    assert body["authorized"] is False and body["read_only"] is True
    listed = client.get("/api/repositories").json()
    assert listed["selected_repository_id"] is None
    assert listed["repositories"][0]["id"] == body["id"]
    detail = client.get(f"/api/repositories/{body['id']}").json()
    assert detail["retrieval"] is None and detail["retrieval_status"] == "unavailable"
    assert body["fixing_branch"] == "refs/heads/dev"
    updated = client.put(f"/api/repositories/{body['id']}", json={"branch": "dev", "fixing_branch": "main"}, headers=H)
    assert updated.status_code == 200 and updated.json()["branch"] == "refs/heads/dev"
    assert updated.json()["fixing_branch"] == "refs/heads/main"
    assert updated.json()["authorized"] is False and updated.json()["read_only"] is True
    selected = client.post(f"/api/repositories/{body['id']}/select", headers=H)
    assert selected.status_code == 200
    assert selected.json()["authorized"] is True
    assert client.get("/api/repositories").json()["selected_repository_id"] == body["id"]
    sources = client.get("/api/sources").json()
    assert sources["connected_repo"] == "o/r" and sources["connected_ref"] == "refs/heads/dev"
    deleted = client.delete(f"/api/repositories/{body['id']}", headers=H)
    assert deleted.status_code == 200 and deleted.json()["cleanup"] == "complete"
    assert client.get("/api/repositories").json()["repositories"] == []
    assert settings.retrievals_dir.exists() is False or list(settings.retrievals_dir.glob("*/session.json")) == []


def test_duplicate_and_url_variants_are_rejected(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    assert add(client).status_code == 200
    assert add(client, "https://github.com/o/r/").status_code == 409
    assert add(client, "https://github.com/o/r.git").status_code == 409
    assert len(client.get("/api/repositories").json()["repositories"]) == 1


def test_put_cannot_change_repository_identity(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    repo_id = add(client).json()["id"]
    changed = client.put(f"/api/repositories/{repo_id}",
                         json={"url": "https://github.com/other/repo", "branch": "main"}, headers=H)
    assert changed.status_code == 400
    assert client.get(f"/api/repositories/{repo_id}").json()["repo"] == "o/r"


def test_invalid_url_or_branch_is_rejected_before_save(tmp_path, monkeypatch):
    client, _settings, db, _gh = app_for(tmp_path, monkeypatch)
    bad_url = add(client, "https://gitlab.com/o/r", "main")
    missing = client.post("/api/repositories", json={
        "url": "https://github.com/o/r", "branch": "missing", "fixing_branch": "dev",
    }, headers=H)
    assert bad_url.status_code == 400 and missing.status_code == 400
    assert db["sources"] == {}


def test_add_does_not_select_retrieve_or_start_a_run(tmp_path, monkeypatch):
    client, settings, _db, gh = app_for(tmp_path, monkeypatch)
    created = add(client, "https://github.com/other/repo", "main")
    assert created.status_code == 200
    assert client.get("/api/repositories").json()["selected_repository_id"] is None
    assert client.get("/api/config").json()["connected_repo"] == ""
    assert list(Path(settings.retrievals_dir).glob("*/session.json")) == []
    assert list(Path(settings.runs_dir).glob("*/summary.json")) == []
    assert not any(call[0] == "alerts" for call in gh.calls)


def test_select_persists_across_a_new_app(tmp_path, monkeypatch):
    client, settings, db, gh = app_for(tmp_path, monkeypatch)
    repo_id = add(client).json()["id"]
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 200
    monkeypatch.setattr("securefix.cli._github", lambda s: gh)
    enable_memory_mysql(monkeypatch, db)
    again = TestClient(create_app(settings), base_url="http://127.0.0.1")
    cfg = again.get("/api/config").json()
    assert cfg["connected_repo"] == "o/r" and cfg["connected_ref"] == "refs/heads/main"
    assert again.get("/api/sources").json()["selected_repository_id"] == repo_id


def test_authorization_requires_exact_target_repo_and_branch(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    allowed = add(client, "https://github.com/o/r", "main").json()
    other = add(client, "https://github.com/other/repo", "main").json()
    branch = add(client, "https://github.com/o/dev-repo", "dev").json()
    assert client.post(f"/api/repositories/{allowed['id']}/select", headers=H).status_code == 200
    assert client.get(f"/api/repositories/{allowed['id']}").json()["authorized"] is True
    assert other["authorized"] is False and other["read_only"] is True
    assert branch["authorized"] is False and branch["read_only"] is True


def test_writes_without_header_are_refused(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    assert client.post("/api/repositories", json={"url": "https://github.com/o/r", "branch": "main"}).status_code == 403
    repo_id = add(client).json()["id"]
    assert client.put(f"/api/repositories/{repo_id}", json={"branch": "dev"}).status_code == 403
    assert client.post(f"/api/repositories/{repo_id}/select").status_code == 403
    assert client.delete(f"/api/repositories/{repo_id}").status_code == 403


def test_mysql_unavailable_does_not_select_target_repo(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    monkeypatch.setattr("securefix.cli._github", lambda s: FakeGH())
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    listed = client.get("/api/repositories")
    sources = client.get("/api/sources")
    connected = client.post("/api/sources/github", json={
        "url": "https://github.com/o/r", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    cfg = client.get("/api/config").json()
    assert listed.status_code == 503 and sources.status_code == 503 and connected.status_code == 503
    assert "MySQL" in listed.json()["detail"]
    assert cfg["connected_repo"] == "" and cfg["connected_ref"] == ""
    assert cfg["repo"] == ""
    assert cfg["repository_management"] == "unavailable"


def test_failed_persistence_does_not_claim_saved_or_selected(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)

    def boom(self, *args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(HistoryStore, "save_repository", boom)
    monkeypatch.setattr(HistoryStore, "connect_repository", boom)
    added = add(client)
    connected = client.post("/api/sources/github", json={
        "url": "https://github.com/o/r", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    assert added.status_code == 503 and connected.status_code == 503
    assert client.get("/api/config").json()["connected_repo"] == ""
    assert client.get("/api/config").json()["connected_repo"] == ""


def test_mutations_are_refused_while_a_run_is_active(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    gate = threading.Event()
    wire(monkeypatch, settings, gate)

    class GH:
        def list_alerts(self, repo, ref=None):
            return [FIXTURE]

        def get_repository(self, repo):
            return {"visibility": "public", "private": False, "default_branch": "main", "permissions": {"pull": True}}

        def list_branches(self, repo):
            return ["main", "dev"]

    monkeypatch.setattr("securefix.cli._github", lambda s: GH())
    enable_memory_mysql(monkeypatch)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    repo_id = add(client).json()["id"]
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 200
    started = start_run(client, [1])
    assert started.status_code == 202
    assert add(client, "https://github.com/other/repo").status_code == 409
    assert client.put(f"/api/repositories/{repo_id}", json={"branch": "main"}, headers=H).status_code == 409
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 409
    assert client.delete(f"/api/repositories/{repo_id}", headers=H).status_code == 409
    assert client.post("/api/sources/github", json={"url": "https://github.com/o/r", "branch": "main"},
                       headers=H).status_code == 409
    gate.set()
    wait(client, started.json()["run_id"])


def test_sources_github_saves_and_selects(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    connected = client.post("/api/sources/github", json={
        "url": "https://github.com/other/repo", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    assert connected.status_code == 200
    body = connected.json()
    assert body["read_only"] is False and body["authorized"] is True and body["persistence"] == "complete"
    assert client.get("/api/sources").json()["connected_repo"] == "other/repo"
    assert client.get("/api/config").json()["connected_repo"] == "other/repo"


def test_migration_keeps_existing_rows_without_inventing_a_branch(tmp_path):
    settings = make_settings(tmp_path)
    settings = settings.__class__(**{**settings.__dict__, "mysql_host": "db", "mysql_user": "u", "mysql_database": "s"})
    db = empty_db()
    db["columns"] = {"repo", "url", "visibility", "operation_id", "updated_at"}
    for repo, visibility, operation_id in (
        ("AishwaryaSynradar/securefix_ai", "private", "source-op-001"),
        ("dSahilP/random-repo-test-code-scan", "public", "source:dSahilP/random-repo-test-code-scan"),
        ("octocat/Hello-World", "public", "source:octocat/Hello-World"),
    ):
        db["sources"][repo] = {
            "repo": repo, "url": f"https://github.com/{repo}", "visibility": visibility,
            "operation_id": operation_id, "updated_at": "2026-01-01", "branch": None,
        }
    store = HistoryStore(settings, connect=lambda: MemoryConn(db))
    store.available = lambda: True
    store.initialize()
    rows = store.list_repositories()
    assert [row["repo"] for row in rows] == [
        "AishwaryaSynradar/securefix_ai", "dSahilP/random-repo-test-code-scan", "octocat/Hello-World"]
    assert all(row["id"] for row in rows)
    assert all(row["branch"] is None for row in rows)
    assert all(row.get("fixing_branch") is None for row in rows)
    assert "fixing_branch" in db["alters"]
    assert "github_token" in db["alters"]
    assert "github_api_url" in db["alters"]
    assert store.selected_repository() is None


def test_null_branch_cannot_be_selected_or_authorized(tmp_path, monkeypatch):
    db = empty_db()
    db["sources"][1] = {
        "id": 1, "repo": "o/r", "url": "https://github.com/o/r", "visibility": "public",
        "branch": None, "fixing_branch": None, "default_branch": None, "validation_status": None, "validated_at": None,
        "updated_at": "2026-01-01",
    }
    db["next_id"] = 2
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch, db)
    detail = client.get("/api/repositories/1").json()
    assert detail["branch"] is None and detail["fixing_branch"] is None and detail["authorized"] is False
    assert detail["retrieval_status"] == "unavailable"
    refused = client.post("/api/repositories/1/select", headers=H)
    assert refused.status_code == 400


def test_unknown_branch_history_is_not_treated_as_the_saved_branch(tmp_path, monkeypatch):
    client, settings, _db, _gh = app_for(tmp_path, monkeypatch)
    repo_id = add(client).json()["id"]
    folder = settings.retrievals_dir / "old"
    folder.mkdir(parents=True)
    (folder / "session.json").write_text(json.dumps({
        "session_id": "old", "repo": "o/r", "requested_ref": "", "status": "alerts_retrieved",
        "alert_count": 0, "findings": [], "created_at": "2026-01-01T00:00:00+00:00",
    }), encoding="utf-8")
    detail = client.get(f"/api/repositories/{repo_id}").json()
    assert detail["retrieval"] is None and detail["retrieval_status"] == "unavailable"


def test_failed_connect_does_not_change_the_in_memory_connection(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    repo_id = add(client).json()["id"]
    client.post(f"/api/repositories/{repo_id}/select", headers=H)

    def boom(self, *args, **kwargs):
        raise RuntimeError("write failed")

    monkeypatch.setattr(HistoryStore, "connect_repository", boom)
    failed = client.post("/api/sources/github", json={
        "url": "https://github.com/other/repo", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    assert failed.status_code == 503
    assert client.get("/api/overview").json()["connected_repo"] == "o/r"


def test_delete_rolls_back_and_reports_incomplete_cleanup(tmp_path, monkeypatch):
    client, settings, db, _gh = app_for(tmp_path, monkeypatch)
    keep = add(client, "https://github.com/other/repo").json()["id"]
    repo_id = add(client).json()["id"]
    client.post(f"/api/repositories/{repo_id}/select", headers=H)
    folder = settings.retrievals_dir / "s1"
    folder.mkdir(parents=True)
    (folder / "session.json").write_text(json.dumps({"session_id": "s1", "repo": "o/r"}), encoding="utf-8")
    other = settings.retrievals_dir / "s2"
    other.mkdir(parents=True)
    (other / "session.json").write_text(json.dumps({"session_id": "s2", "repo": "other/repo"}), encoding="utf-8")
    db["retrievals"]["s1"] = {"session_id": "s1", "repo": "o/r"}
    db["retrievals"]["s2"] = {"session_id": "s2", "repo": "other/repo"}
    db["findings"][("s1", 1)] = {"session_id": "s1", "alert_number": 1, "repo": "o/r"}
    db["runs"]["run1"] = {"run_id": "run1", "repo": "o/r"}

    original = HistoryStore.delete_repository

    def fail(self, repository_id):
        with self.transaction() as cur:
            cur.execute(self.queries["get_source"], (repository_id,))
            cur.execute(self.queries["delete_findings_for_repo"], ("o/r",))
            raise RuntimeError("mysql failed")

    monkeypatch.setattr(HistoryStore, "delete_repository", fail)
    failed = client.delete(f"/api/repositories/{repo_id}", headers=H)
    assert failed.status_code == 503
    monkeypatch.setattr(HistoryStore, "delete_repository", original)
    listed = {row["repo"] for row in client.get("/api/repositories").json()["repositories"]}
    assert listed == {"o/r", "other/repo"}
    assert (folder / "session.json").exists()
    assert client.get("/api/sources").json()["connected_repo"] == "o/r"

    def incomplete(path):
        raise OSError("locked")

    monkeypatch.setattr("securefix.api.shutil.rmtree", incomplete)
    partial = client.delete(f"/api/repositories/{repo_id}", headers=H)
    assert partial.status_code == 500
    assert partial.json()["deleted"] is True and partial.json()["cleanup"] == "incomplete"
    assert "o/r" not in {row["repo"] for row in client.get("/api/repositories").json()["repositories"]}
    assert client.get(f"/api/repositories/{keep}").status_code == 200
    assert (other / "session.json").exists()
