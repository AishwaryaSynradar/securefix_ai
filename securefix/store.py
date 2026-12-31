"""MySQL history store. JSON files remain the detailed records."""

from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

SQL_PATH = Path(__file__).resolve().parents[1] / "sql" / "securefix.sql"


class DatabaseUnavailable(RuntimeError):
    """MySQL is not configured or cannot be reached."""


def mysql_configured(settings) -> bool:
    return bool(getattr(settings, "mysql_host", "") and getattr(settings, "mysql_user", "")
                and getattr(settings, "mysql_database", ""))


def load_sql(path: Path = SQL_PATH) -> tuple[list[str], dict[str, str]]:
    init: list[str] = []
    queries: dict[str, str] = {}
    current = None
    buf: list[str] = []

    def flush():
        text = "\n".join(buf).strip().rstrip(";")
        if not text:
            return
        if current is None:
            init.extend(part.strip() for part in text.split(";") if part.strip())
        else:
            queries[current] = text

    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("-- name:"):
            flush()
            buf.clear()
            current = line.split(":", 1)[1].strip()
            continue
        if line.startswith("--"):
            continue
        buf.append(line)
    flush()
    return init, queries


class HistoryStore:
    def __init__(self, settings, connect=None):
        self.settings = settings
        self._connect = connect
        self._init, self.queries = load_sql()
        self._available = None
        self._fetched = {}

    def available(self) -> bool:
        if self._available is not None:
            return self._available
        if not mysql_configured(self.settings):
            self._available = False
            return False
        try:
            with self._connection() as conn:
                conn.cursor().execute("SELECT 1")
            self._available = True
        except Exception:
            self._available = False
        return self._available

    def _forget(self) -> None:
        self._available = None
        self._fetched.clear()

    def initialize(self) -> None:
        with self._connection() as conn:
            cur = conn.cursor()
            for statement in self._init:
                cur.execute(statement)
            self._migrate_sources(cur)
            conn.commit()

    def _migrate_sources(self, cur) -> None:
        # Existing databases keep their rows. CREATE TABLE IF NOT EXISTS does not add columns.
        cur.execute("SHOW COLUMNS FROM sources")
        columns = {row[0] for row in cur.fetchall()}
        additions = (
            ("id", "ALTER TABLE sources ADD COLUMN id BIGINT NOT NULL AUTO_INCREMENT UNIQUE FIRST"),
            ("branch", "ALTER TABLE sources ADD COLUMN branch VARCHAR(255) NULL"),
            ("fixing_branch", self.queries["add_fixing_branch"]),
            ("github_token", self.queries["add_github_token"]),
            ("github_api_url", self.queries["add_github_api_url"]),
            ("default_branch", "ALTER TABLE sources ADD COLUMN default_branch VARCHAR(255) NULL"),
            ("validation_status", "ALTER TABLE sources ADD COLUMN validation_status VARCHAR(32) NULL"),
            ("validated_at", "ALTER TABLE sources ADD COLUMN validated_at TIMESTAMP NULL"),
        )
        for name, statement in additions:
            if name not in columns:
                cur.execute(statement)

    @contextmanager
    def transaction(self):
        self._forget()
        conn = self._connection()
        try:
            cur = conn.cursor()
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _rows(self, cur) -> list[dict]:
        columns = [col[0] for col in cur.description]
        return [dict(zip(columns, row, strict=True)) for row in cur.fetchall()]

    def list_repositories(self) -> list[dict]:
        return self.fetch("list_sources")

    def get_repository(self, repository_id: int) -> dict | None:
        rows = self.fetch("get_source", (repository_id,))
        return rows[0] if rows else None

    def get_repository_by_repo(self, repo: str) -> dict | None:
        rows = self.fetch("get_source_by_repo", (repo,))
        return rows[0] if rows else None

    def selected_repository(self) -> dict | None:
        rows = self.fetch("get_setting", ("selected_repository_id",))
        if not rows or not rows[0].get("setting_value"):
            return None
        try:
            repository_id = int(rows[0]["setting_value"])
        except (TypeError, ValueError):
            return None
        return self.get_repository(repository_id)

    def save_repository(self, repo: str, url: str, visibility: str, branch: str,
                        default_branch: str | None, validated_at, fixing_branch: str | None = None,
                        github_token: str | None = None, github_api_url: str | None = None) -> dict:
        with self.transaction() as cur:
            cur.execute(self.queries["get_source_by_repo"], (repo,))
            if self._rows(cur):
                raise ValueError("duplicate repository")
            try:
                cur.execute(self.queries["insert_source"], (
                    repo, url, visibility, branch, fixing_branch, github_token, github_api_url,
                    default_branch, "validated", validated_at, f"source:{repo}"))
            except Exception as exc:
                if "Duplicate" in str(exc) or "duplicate" in str(exc).lower():
                    raise ValueError("duplicate repository") from exc
                raise
            cur.execute(self.queries["get_source_by_repo"], (repo,))
            rows = self._rows(cur)
        return rows[0]

    def update_repository(self, repository_id: int, url: str, visibility: str, branch: str,
                          default_branch: str | None, validated_at, fixing_branch: str | None = None,
                          github_token: str | None = None, github_api_url: str | None = None) -> dict:
        with self.transaction() as cur:
            cur.execute(self.queries["update_source"], (
                url, visibility, branch, fixing_branch, github_token, github_api_url,
                default_branch, "validated", validated_at, repository_id))
            cur.execute(self.queries["get_source"], (repository_id,))
            rows = self._rows(cur)
        if not rows:
            raise KeyError(repository_id)
        return rows[0]

    def select_repository(self, repository_id: int, url: str, visibility: str, branch: str,
                          default_branch: str | None, validated_at) -> dict:
        # Connect and select may refresh validation fields. They must not rewrite either saved branch.
        del branch, default_branch
        with self.transaction() as cur:
            cur.execute(self.queries["mark_source_validated"], (
                url, visibility, "validated", validated_at, repository_id))
            cur.execute(self.queries["upsert_setting"], ("selected_repository_id", str(repository_id)))
            cur.execute(self.queries["get_source"], (repository_id,))
            rows = self._rows(cur)
        if not rows:
            raise KeyError(repository_id)
        return rows[0]

    def connect_repository(self, repo: str, url: str, visibility: str, branch: str,
                           default_branch: str | None, validated_at, fixing_branch: str | None = None) -> dict:
        with self.transaction() as cur:
            cur.execute(self.queries["get_source_by_repo"], (repo,))
            existing = self._rows(cur)
            if existing:
                repository_id = existing[0]["id"]
                cur.execute(self.queries["mark_source_validated"], (
                    url, visibility, "validated", validated_at, repository_id))
            else:
                cur.execute(self.queries["insert_source"], (
                    repo, url, visibility, branch, fixing_branch, None, None,
                    default_branch, "validated", validated_at, f"source:{repo}"))
                cur.execute(self.queries["get_source_by_repo"], (repo,))
                repository_id = self._rows(cur)[0]["id"]
            cur.execute(self.queries["upsert_setting"], ("selected_repository_id", str(repository_id)))
            cur.execute(self.queries["get_source"], (repository_id,))
            rows = self._rows(cur)
        return rows[0]

    def delete_repository(self, repository_id: int) -> dict:
        with self.transaction() as cur:
            cur.execute(self.queries["get_source"], (repository_id,))
            rows = self._rows(cur)
            if not rows:
                raise KeyError(repository_id)
            repo = rows[0]["repo"]
            cur.execute(self.queries["delete_findings_for_repo"], (repo,))
            cur.execute(self.queries["delete_retrievals_for_repo"], (repo,))
            cur.execute(self.queries["delete_runs_for_repo"], (repo,))
            cur.execute(self.queries["get_setting"], ("selected_repository_id",))
            selected = self._rows(cur)
            if selected and selected[0].get("setting_value") == str(repository_id):
                cur.execute(self.queries["upsert_setting"], ("selected_repository_id", ""))
            cur.execute(self.queries["delete_source"], (repository_id,))
        return rows[0]

    def execute(self, name: str, params: tuple = ()) -> None:
        self._forget()
        with self._connection() as conn:
            conn.cursor().execute(self.queries[name], params)
            conn.commit()

    def fetch(self, name: str, params: tuple = ()) -> list[dict]:
        key = (name, params)
        cached = self._fetched.get(key)
        if cached is not None:
            return [dict(row) for row in cached]
        with self._connection() as conn:
            cur = conn.cursor()
            cur.execute(self.queries[name], params)
            rows = cur.fetchall()
            columns = [col[0] for col in cur.description]
        found = [dict(zip(columns, row, strict=True)) for row in rows]
        self._fetched[key] = found
        return [dict(row) for row in found]

    def _connection(self):
        if self._connect is not None:
            return self._connect()
        from securefix.db import get_connection

        return get_connection(self.settings)


# shortcut: in-process locks only. Cross-process locking needs separate approval.
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def operation_lock(key: str) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def safe_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    loaded = json.loads(tmp.read_text(encoding="utf-8"))
    if loaded != payload:
        raise ValueError("temporary JSON did not match the intended record")
    os.replace(tmp, path)


def write_failure(folder: Path, operation_id: str, kind: str, error: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    payload = {"operation_id": operation_id, "kind": kind, "error": error, "reconciled": False}
    safe_write_json(folder / "persistence.json", payload)


def record_run(settings, run_id: str, repo: str, ref: str) -> dict:
    folder = Path(settings.runs_dir) / run_id
    operation_id = f"run:{run_id}"
    store = HistoryStore(settings)
    try:
        if not store.available():
            raise DatabaseUnavailable("MySQL is unavailable.")
        store.initialize()
        store.execute("upsert_run", (run_id, operation_id, repo, ref or "", str(folder), 1))
        failure = folder / "persistence.json"
        if failure.exists():
            data = json.loads(failure.read_text(encoding="utf-8"))
            data["reconciled"] = True
            safe_write_json(failure, data)
        return {"persistence": "complete"}
    except Exception as exc:
        write_failure(folder, operation_id, "run", str(exc) or type(exc).__name__)
        return {"persistence": "incomplete", "error": "MySQL write failed."}


def normalize_repo(value) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.count("/") != 1:
        return None
    owner, name = text.split("/")
    if not owner or not name or " " in text:
        return None
    return text


def valid_alert_number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _failure_record(folder: Path) -> tuple[dict | None, str | None]:
    path = folder / "persistence.json"
    if not path.exists():
        return None, None
    try:
        data = read_json(path)
    except (OSError, ValueError):
        return None, "persistence.json is unreadable"
    if not isinstance(data, dict):
        return None, "persistence.json is unreadable"
    return data, None


def verify_retrieval(settings, store: HistoryStore | None, folder: Path | None, row: dict | None = None) -> dict:
    problems: list[str] = []
    original = None
    reconciliation = {"status": "none", "error": ""}
    checked_at = _now()
    session = None
    if folder is not None:
        failure, failure_error = _failure_record(folder)
        if failure_error:
            problems.append(failure_error)
        elif failure:
            original = {
                "operation_id": failure.get("operation_id") or "",
                "error": failure.get("error") or "",
                "failed_at": failure.get("failed_at") or None,
            }
            reconciliation = {
                "status": "reconciled" if failure.get("reconciled") is True else "required",
                "error": failure.get("error") or "",
            }
            if failure.get("reconciled") is not True:
                problems.append("persistence failure is not reconciled")
        session_path = folder / "session.json"
        if not session_path.exists():
            problems.append("session.json is missing")
        else:
            try:
                session = read_json(session_path)
            except (OSError, ValueError):
                problems.append("session.json is unreadable")
                session = None
            if session is not None and not isinstance(session, dict):
                problems.append("session.json is unreadable")
                session = None
    else:
        problems.append("local retrieval artifacts are missing")

    if session is not None:
        session_id = session.get("session_id")
        if not isinstance(session_id, str) or not session_id or (folder is not None and session_id != folder.name):
            problems.append("session identity does not match the folder")
        repo = normalize_repo(session.get("repo"))
        branch = session.get("requested_ref")
        if repo is None:
            problems.append("session repository is missing or invalid")
        if not isinstance(branch, str) or not branch.strip():
            problems.append("session branch is missing or blank")
        findings = session.get("findings")
        alert_count = session.get("alert_count")
        expected: set[int] = set()
        if not isinstance(findings, list):
            problems.append("session findings are missing or invalid")
        elif not isinstance(alert_count, int) or isinstance(alert_count, bool) or alert_count != len(findings):
            problems.append("alert_count does not match the findings list")
        else:
            for finding in findings:
                number = finding.get("alert_number") if isinstance(finding, dict) else None
                if not valid_alert_number(number):
                    problems.append("finding alert_number is invalid")
                    expected = set()
                    break
                if number in expected:
                    problems.append("duplicate finding alert_number")
                    break
                expected.add(number)
    else:
        repo = None
        branch = None
        expected = set()
        session_id = (row or {}).get("session_id")

    if store is None or not store.available():
        problems.append("verification could not finish because MySQL cannot be reached")
        return _result(False, problems, original, reconciliation, checked_at)

    try:
        rows = [item for item in store.fetch("list_retrievals") if item.get("session_id") == session_id]
        finding_rows = [item for item in store.fetch("list_findings") if item.get("session_id") == session_id]
    except Exception:
        problems.append("verification could not finish because MySQL records could not be read")
        return _result(False, problems, original, reconciliation, checked_at)

    if len(rows) != 1:
        problems.append("MySQL retrieval record is missing" if not rows else "duplicate MySQL retrieval records")
    else:
        db = rows[0]
        db_repo = normalize_repo(db.get("repo"))
        db_branch = db.get("requested_ref")
        if db_repo is None:
            problems.append("MySQL repository is missing or invalid")
        if not isinstance(db_branch, str) or not db_branch.strip():
            problems.append("MySQL branch is missing or blank")
        if repo and db_repo and repo != db_repo:
            problems.append("repository does not match the MySQL record")
        if isinstance(branch, str) and isinstance(db_branch, str) and branch != db_branch:
            problems.append("branch does not match the MySQL record")
        actual: set[int] = set()
        bad_db = False
        for item in finding_rows:
            number = item.get("alert_number")
            if not valid_alert_number(number):
                problems.append("MySQL finding alert_number is invalid")
                bad_db = True
                break
            if number in actual:
                problems.append("duplicate MySQL finding alert_number")
                bad_db = True
                break
            actual.add(number)
        if not bad_db and session is not None and "finding alert_number is invalid" not in problems and "duplicate finding alert_number" not in problems:
            if expected != actual:
                problems.append("finding identities do not match MySQL")

    finished = "verification could not finish because MySQL cannot be reached" not in problems and \
        "verification could not finish because MySQL records could not be read" not in problems
    return _result(finished and not problems, problems, original, reconciliation, checked_at, finished)


def _result(complete, problems, original, reconciliation, checked_at, finished=True) -> dict:
    return {
        "persistence": "complete" if complete else "incomplete",
        "original_failure": original,
        "reconciliation": reconciliation,
        "verification": {"finished": finished and not any(p.startswith("verification could not finish") for p in problems),
                         "checked_at": checked_at, "problems": problems},
    }


def apply_retrieval_verification(settings, store, folder: Path, session: dict) -> dict:
    key = f"retrieval:{folder.name}"
    with operation_lock(key):
        current = read_json(folder / "session.json")
        snapshot = json.dumps(current, sort_keys=True)
        result = verify_retrieval(settings, store, folder)
        latest = read_json(folder / "session.json")
        if json.dumps(latest, sort_keys=True) != snapshot and latest.get("persistence") == "complete" and result["persistence"] != "complete":
            result = verify_retrieval(settings, store, folder)
            current = latest
        view = {**current, **result}
        if result["persistence"] == "complete" and (
                current.get("persistence") != "complete" or current.get("verification") != result["verification"]):
            updated = {**current, **result}
            try:
                safe_write_json(folder / "session.json", updated)
            except Exception:
                result = {**result, "persistence": "incomplete"}
                result["verification"] = {**result["verification"], "finished": False,
                                          "problems": [*result["verification"]["problems"], "session.json could not be updated"]}
                view = {**current, **result}
                return view
            view = updated
        elif result["persistence"] != "complete" and current.get("persistence") == "complete":
            updated = {**current, **result}
            try:
                safe_write_json(folder / "session.json", updated)
                view = updated
            except Exception:
                view = {**current, **result, "persistence": "incomplete"}
        return view


def reconcile(settings, store: HistoryStore | None = None) -> int:
    store = store or HistoryStore(settings)
    if not store.available():
        return 0
    store.initialize()
    done = 0
    retrieval_root = Path(getattr(settings, "retrievals_dir", "retrievals"))
    run_root = Path(settings.runs_dir)
    if run_root.exists():
        for path in run_root.glob("*/persistence.json"):
            done += _reconcile_run(store, path)
    if retrieval_root.exists():
        folders = {path.parent for path in retrieval_root.glob("*/session.json")}
        folders.update(path.parent for path in retrieval_root.glob("*/persistence.json"))
        for folder in folders:
            done += _reconcile_retrieval(settings, store, folder)
    return done


def _reconcile_run(store: HistoryStore, path: Path) -> int:
    folder = path.parent
    with operation_lock(f"run:{folder.name}"):
        try:
            data = read_json(path)
        except (OSError, ValueError):
            return 0
        if not isinstance(data, dict) or data.get("reconciled"):
            return 0
        operation_id = data.get("operation_id") or ""
        try:
            summary = folder / "summary.json"
            repo = ""
            if summary.exists():
                alerts = read_json(summary)
                first = folder / f"alert-{alerts[0]['alert']}.json" if alerts else None
                if first and first.exists():
                    repo = read_json(first).get("repo", "")
            store.execute("upsert_run", (folder.name, operation_id, repo, "", str(folder), 1))
            store.execute("upsert_failure", (operation_id, data.get("kind", ""), str(folder), data.get("error", "")))
            store.execute("mark_failure_reconciled", (operation_id,))
            data["reconciled"] = True
            safe_write_json(path, data)
            return 1
        except Exception:
            return 0


def _reconcile_retrieval(settings, store: HistoryStore, folder: Path) -> int:
    key = f"retrieval:{folder.name}"
    with operation_lock(key):
        failure, failure_error = _failure_record(folder)
        if failure_error:
            return 0
        session_path = folder / "session.json"
        try:
            session = read_json(session_path)
        except (OSError, ValueError):
            return 0
        if not isinstance(session, dict):
            return 0
        operation_id = (failure or {}).get("operation_id") or f"retrieval:{session.get('session_id') or folder.name}"
        changed = 0
        try:
            if failure and failure.get("reconciled") is not True:
                store.execute("upsert_retrieval", (
                    session["session_id"], operation_id, session["repo"], session["requested_ref"],
                    session["status"], session.get("analysis_id"), str(folder), 1))
                for finding in session.get("findings", []):
                    if not isinstance(finding, dict) or not valid_alert_number(finding.get("alert_number")):
                        return 0
                    store.execute("upsert_finding", (
                        session["session_id"], finding["alert_number"], finding["repo"],
                        finding.get("instance_ref") or "", finding.get("analysis_id"),
                        f"finding:{session['session_id']}:{finding['alert_number']}"))
                store.execute("upsert_failure",
                              (operation_id, failure.get("kind", "retrieval"), str(folder), failure.get("error", "")))
                store.execute("mark_failure_reconciled", (operation_id,))
                kept = dict(failure)
                kept["reconciled"] = True
                safe_write_json(folder / "persistence.json", kept)
                changed = 1
            before = session.get("persistence")
            view = verify_retrieval(settings, store, folder)
            current = read_json(session_path)
            if view["persistence"] == "complete" and current.get("persistence") != "complete":
                safe_write_json(session_path, {**current, **view})
                changed = 1
            elif before != view["persistence"] and view["persistence"] != "complete":
                safe_write_json(session_path, {**current, **view})
            return changed
        except Exception:
            return 0
