import json
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.store import HistoryStore, apply_retrieval_verification, reconcile, safe_write_json, verify_retrieval
from test_api import make_settings
from test_repositories import enable_memory_mysql
from view_support import seed_db


class MemoryConn:
    def __init__(self, db):
        self.db = db
        self._rows = []
        self.description = []

    def cursor(self):
        return self

    def execute(self, sql, params=()):
        if sql.startswith("SELECT 1"):
            self._rows = [(1,)]
            self.description = [("1",)]
        elif "INSERT INTO retrieval_sessions" in sql:
            self.db["retrievals"][params[0]] = {
                "session_id": params[0], "operation_id": params[1], "repo": params[2],
                "requested_ref": params[3], "status": params[4], "analysis_id": params[5],
                "artifact_path": params[6], "persistence_complete": params[7],
            }
        elif "INSERT INTO findings" in sql:
            self.db["findings"][(params[0], params[1])] = {
                "session_id": params[0], "alert_number": params[1], "repo": params[2],
                "instance_ref": params[3], "analysis_id": params[4], "operation_id": params[5],
            }
        elif "INSERT INTO write_failures" in sql:
            previous = self.db["failures"].get(params[0], {})
            self.db["failures"][params[0]] = {
                "operation_id": params[0], "kind": params[1], "artifact_path": params[2],
                "error_text": params[3], "reconciled": 0, "failed_at": previous.get("failed_at"),
            }
        elif sql.startswith("UPDATE write_failures SET reconciled"):
            if params[0] in self.db["failures"]:
                self.db["failures"][params[0]]["reconciled"] = 1
        elif "FROM retrieval_sessions" in sql:
            keys = ("session_id", "repo", "requested_ref", "status", "analysis_id",
                    "artifact_path", "persistence_complete", "created_at")
            self.description = [(key,) for key in keys]
            self._rows = []
            for row in self.db["retrievals"].values():
                row.setdefault("created_at", "2026-01-01")
                self._rows.append(tuple(row.get(key) for key in keys))
        elif "FROM findings" in sql:
            self.description = [(key,) for key in (
                "session_id", "alert_number", "repo", "instance_ref", "analysis_id", "operation_id")]
            self._rows = [tuple(row[key] for key in (
                "session_id", "alert_number", "repo", "instance_ref", "analysis_id", "operation_id"))
                for row in self.db["findings"].values()]
        elif "FROM write_failures" in sql and "reconciled = 0" in sql:
            self.description = [("operation_id",), ("kind",), ("artifact_path",), ("error_text",)]
            self._rows = [(row["operation_id"], row["kind"], row["artifact_path"], row["error_text"])
                          for row in self.db["failures"].values() if not row["reconciled"]]
        elif "FROM write_failures" in sql:
            self.description = [(key,) for key in (
                "operation_id", "kind", "artifact_path", "error_text", "reconciled")]
            self._rows = [tuple(row[key] for key in (
                "operation_id", "kind", "artifact_path", "error_text", "reconciled"))
                for row in self.db["failures"].values()]
        elif "FROM remediation_runs" in sql:
            self.description = [(key,) for key in (
                "run_id", "repo", "ref_name", "json_path", "persistence_complete", "created_at")]
            self._rows = []
        else:
            self._rows = []
            self.description = []

    def fetchall(self):
        return self._rows

    def commit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def mysql_settings(tmp_path):
    settings = make_settings(tmp_path)
    return settings.__class__(**{**settings.__dict__, "mysql_host": "db", "mysql_user": "u", "mysql_database": "s"})


def store_for(settings, db):
    store = HistoryStore(settings, connect=lambda: MemoryConn(db))
    store.available = lambda: True
    store.initialize = lambda: None
    return store


def write_session(folder: Path, session_id="s1", alerts=(1,), repo="o/r", ref="refs/heads/main", persistence="incomplete"):
    folder.mkdir(parents=True, exist_ok=True)
    findings = [{"repo": repo, "alert_number": number, "instance_ref": ref} for number in alerts]
    session = {
        "session_id": session_id, "repo": repo, "requested_ref": ref, "status": "alerts_retrieved",
        "label": "Existing alerts retrieved", "alert_count": len(findings), "findings": findings,
        "created_at": "2026-01-01T00:00:00+00:00", "persistence": persistence,
    }
    (folder / "session.json").write_text(json.dumps(session, indent=2), encoding="utf-8")
    return session


def test_zero_finding_retrieval_can_be_complete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder, alerts=())
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {}, "failures": {}}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "complete"
    assert result["verification"]["finished"] is True


def test_invalid_and_duplicate_alert_numbers_are_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    session = write_session(folder, alerts=(1,))
    session["findings"] = [{"alert_number": True}, {"alert_number": 1}, {"alert_number": 1}]
    session["alert_count"] = 3
    (folder / "session.json").write_text(json.dumps(session), encoding="utf-8")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "incomplete"
    assert any("alert_number" in problem for problem in result["verification"]["problems"])


def test_branch_mismatch_and_blank_repo_are_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder, ref="refs/heads/main")
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {("s1", 1): {
        "session_id": "s1", "alert_number": 1, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f",
    }}, "failures": {}}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "incomplete"
    assert "branch does not match the MySQL record" in result["verification"]["problems"]
    session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    session["repo"] = " "
    (folder / "session.json").write_text(json.dumps(session), encoding="utf-8")
    blank = verify_retrieval(settings, store_for(settings, db), folder)
    assert "session repository is missing or invalid" in blank["verification"]["problems"]


def test_missing_artifacts_and_unfinished_verification_are_not_complete(tmp_path):
    settings = mysql_settings(tmp_path)
    row = {"session_id": "session-001", "repo": "o/r", "requested_ref": "main"}
    missing = verify_retrieval(settings, store_for(settings, {"retrievals": {}, "findings": {}, "failures": {}}), None, row)
    assert missing["persistence"] == "incomplete"
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    down = verify_retrieval(settings, None, folder)
    assert down["persistence"] == "incomplete"
    assert down["verification"]["finished"] is False


def test_reconcile_restores_mysql_and_keeps_original_failure(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "MySQL is unavailable.",
        "failed_at": "2026-01-01T00:00:00+00:00", "reconciled": False,
    }), encoding="utf-8")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    store = store_for(settings, db)
    assert reconcile(settings, store) == 1
    assert reconcile(settings, store) == 0
    assert list(db["retrievals"]) == ["s1"]
    assert list(db["findings"]) == [("s1", 1)]
    saved = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    failure = json.loads((folder / "persistence.json").read_text(encoding="utf-8"))
    assert saved["persistence"] == "complete"
    assert saved["original_failure"]["error"] == "MySQL is unavailable."
    assert saved["original_failure"]["failed_at"] == "2026-01-01T00:00:00+00:00"
    assert saved["reconciliation"]["status"] == "reconciled"
    assert failure["error"] == "MySQL is unavailable."
    assert failure["reconciled"] is True


def test_malformed_session_is_not_reconciled_complete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    folder.mkdir(parents=True)
    (folder / "session.json").write_text("{", encoding="utf-8")
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "down", "reconciled": False,
    }), encoding="utf-8")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    assert reconcile(settings, store_for(settings, db)) == 0
    assert db["retrievals"] == {}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "incomplete"


def test_failed_replace_keeps_original_session(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    path.write_text('{"persistence": "incomplete"}', encoding="utf-8")

    def boom(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr("securefix.store.os.replace", boom)
    try:
        safe_write_json(path, {"persistence": "complete"})
    except OSError:
        pass
    assert json.loads(path.read_text(encoding="utf-8"))["persistence"] == "incomplete"


def test_concurrent_reconcile_does_not_duplicate(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "down", "reconciled": False,
    }), encoding="utf-8")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    store = store_for(settings, db)
    threads = [threading.Thread(target=reconcile, args=(settings, store)) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert list(db["retrievals"]) == ["s1"]
    assert json.loads((folder / "session.json").read_text(encoding="utf-8"))["persistence"] == "complete"


def test_overview_latest_and_history_share_persistence(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "MySQL is unavailable.", "reconciled": False,
    }), encoding="utf-8")
    db = enable_memory_mysql(monkeypatch)
    seed_db(db)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    latest = client.get("/api/retrievals/latest").json()
    overview = client.get("/api/overview").json()["retrieval"]
    history = client.get("/api/history").json()
    assert latest["persistence"] == overview["persistence"] == "complete"
    assert history["retrievals"][0]["persistence"] == "complete"
    assert latest["original_failure"]["error"] == "MySQL is unavailable."
    assert history["retrievals"][0]["original_failure"]["error"] == "MySQL is unavailable."


def test_unexpected_mysql_finding_is_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder, alerts=(1,))
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {
        ("s1", 1): {"session_id": "s1", "alert_number": 1, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f1"},
        ("s1", 2): {"session_id": "s1", "alert_number": 2, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f2"},
    }, "failures": {}}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "incomplete"
    assert "finding identities do not match MySQL" in result["verification"]["problems"]


def test_numeric_string_alert_number_is_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    session = write_session(folder, alerts=(1,))
    session["findings"] = [{"alert_number": "1"}]
    (folder / "session.json").write_text(json.dumps(session), encoding="utf-8")
    result = verify_retrieval(settings, store_for(settings, {"retrievals": {}, "findings": {}, "failures": {}}), folder)
    assert result["persistence"] == "incomplete"
    assert "finding alert_number is invalid" in result["verification"]["problems"]


def test_repository_mismatch_and_missing_database_row_are_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "other/repo", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {("s1", 1): {
        "session_id": "s1", "alert_number": 1, "repo": "other/repo", "instance_ref": "", "analysis_id": None, "operation_id": "f",
    }}, "failures": {}}
    mismatched = verify_retrieval(settings, store_for(settings, db), folder)
    assert mismatched["persistence"] == "incomplete"
    assert "repository does not match the MySQL record" in mismatched["verification"]["problems"]
    missing = verify_retrieval(settings, store_for(settings, {"retrievals": {}, "findings": {}, "failures": {}}), folder)
    assert missing["persistence"] == "incomplete"
    assert "MySQL retrieval record is missing" in missing["verification"]["problems"]


def test_malformed_persistence_json_is_incomplete(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder, persistence="complete")
    (folder / "persistence.json").write_text("{", encoding="utf-8")
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {("s1", 1): {
        "session_id": "s1", "alert_number": 1, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f",
    }}, "failures": {}}
    result = verify_retrieval(settings, store_for(settings, db), folder)
    assert result["persistence"] == "incomplete"
    assert "persistence.json is unreadable" in result["verification"]["problems"]
    assert (folder / "persistence.json").read_text(encoding="utf-8") == "{"


def test_interrupted_recovery_finishes_session_after_mysql_repair(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder, persistence="incomplete")
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "MySQL is unavailable.", "reconciled": True,
    }), encoding="utf-8")
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {("s1", 1): {
        "session_id": "s1", "alert_number": 1, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f",
    }}, "failures": {}}
    assert reconcile(settings, store_for(settings, db)) == 1
    saved = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    assert saved["persistence"] == "complete"
    assert saved["original_failure"]["error"] == "MySQL is unavailable."
    assert saved["original_failure"]["failed_at"] is None


def test_partial_reconcile_failure_keeps_session_incomplete(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "down", "reconciled": False,
    }), encoding="utf-8")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    store = store_for(settings, db)

    def boom(name, params=()):
        if name == "upsert_finding":
            raise RuntimeError("write failed")
        HistoryStore.execute(store, name, params)

    store.execute = boom
    assert reconcile(settings, store) == 0
    assert json.loads((folder / "session.json").read_text(encoding="utf-8"))["persistence"] == "incomplete"
    assert json.loads((folder / "persistence.json").read_text(encoding="utf-8"))["reconciled"] is False


def test_stale_incomplete_result_does_not_overwrite_complete(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    session = write_session(folder, persistence="complete")
    db = {"retrievals": {"s1": {
        "session_id": "s1", "repo": "o/r", "requested_ref": "refs/heads/main", "status": "alerts_retrieved",
        "analysis_id": None, "artifact_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }}, "findings": {("s1", 1): {
        "session_id": "s1", "alert_number": 1, "repo": "o/r", "instance_ref": "", "analysis_id": None, "operation_id": "f",
    }}, "failures": {}}
    calls = {"n": 0}
    real = verify_retrieval

    def flaky(settings, store, folder, row=None):
        calls["n"] += 1
        if calls["n"] == 1:
            current = json.loads((folder / "session.json").read_text(encoding="utf-8"))
            current["persistence"] = "complete"
            current["marker"] = "newer"
            (folder / "session.json").write_text(json.dumps(current), encoding="utf-8")
            return {"persistence": "incomplete", "original_failure": None, "reconciliation": {"status": "none", "error": ""},
                    "verification": {"finished": True, "checked_at": "stale", "problems": ["stale"]}}
        return real(settings, store, folder, row)

    monkeypatch.setattr("securefix.store.verify_retrieval", flaky)
    view = apply_retrieval_verification(settings, store_for(settings, db), folder, session)
    saved = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    assert view["persistence"] == "complete"
    assert saved["persistence"] == "complete"
    assert saved.get("marker") == "newer"


def test_history_and_latest_reconcile_the_same_session(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    write_session(folder)
    (folder / "persistence.json").write_text(json.dumps({
        "operation_id": "retrieval:s1", "kind": "retrieval", "error": "down", "reconciled": False,
    }), encoding="utf-8")
    db = enable_memory_mysql(monkeypatch)
    seed_db(db)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    errors = []

    def hit(path):
        try:
            response = client.get(path)
            if response.status_code != 200:
                errors.append(response.status_code)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=hit, args=(path,)) for path in ("/api/history", "/api/retrievals/latest", "/api/overview")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert list(db["retrievals"]) == ["s1"]
    assert json.loads((folder / "session.json").read_text(encoding="utf-8"))["persistence"] == "complete"


def test_apply_does_not_mark_complete_when_mysql_missing(tmp_path):
    settings = mysql_settings(tmp_path)
    folder = settings.retrievals_dir / "s1"
    session = write_session(folder, persistence="complete")
    db = {"retrievals": {}, "findings": {}, "failures": {}}
    view = apply_retrieval_verification(settings, store_for(settings, db), folder, session)
    assert view["persistence"] == "incomplete"
