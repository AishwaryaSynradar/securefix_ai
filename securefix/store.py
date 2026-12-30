"""MySQL history store. JSON files remain the detailed records."""

from __future__ import annotations

import json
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

    def available(self) -> bool:
        if not mysql_configured(self.settings):
            return False
        try:
            with self._connection() as conn:
                conn.cursor().execute("SELECT 1")
            return True
        except Exception:
            return False

    def initialize(self) -> None:
        with self._connection() as conn:
            cur = conn.cursor()
            for statement in self._init:
                cur.execute(statement)
            conn.commit()

    def execute(self, name: str, params: tuple = ()) -> None:
        with self._connection() as conn:
            conn.cursor().execute(self.queries[name], params)
            conn.commit()

    def fetch(self, name: str, params: tuple = ()) -> list[dict]:
        with self._connection() as conn:
            cur = conn.cursor()
            cur.execute(self.queries[name], params)
            rows = cur.fetchall()
            columns = [col[0] for col in cur.description]
        return [dict(zip(columns, row, strict=True)) for row in rows]

    def _connection(self):
        if self._connect is not None:
            return self._connect()
        from securefix.db import get_connection

        return get_connection(self.settings)


def write_failure(folder: Path, operation_id: str, kind: str, error: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    payload = {"operation_id": operation_id, "kind": kind, "error": error, "reconciled": False}
    (folder / "persistence.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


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
            failure.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return {"persistence": "complete"}
    except Exception as exc:
        write_failure(folder, operation_id, "run", str(exc) or type(exc).__name__)
        return {"persistence": "incomplete", "error": "MySQL write failed."}


def reconcile(settings, store: HistoryStore | None = None) -> int:
    store = store or HistoryStore(settings)
    if not store.available():
        return 0
    store.initialize()
    done = 0
    roots = [Path(settings.runs_dir), Path(getattr(settings, "retrievals_dir", "retrievals"))]
    for root in roots:
        if not root.exists():
            continue
        for path in root.glob("*/persistence.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if data.get("reconciled"):
                continue
            operation_id = data.get("operation_id") or ""
            folder = path.parent
            try:
                if data.get("kind") == "run":
                    summary = folder / "summary.json"
                    repo = ""
                    if summary.exists():
                        alerts = json.loads(summary.read_text(encoding="utf-8"))
                        first = folder / f"alert-{alerts[0]['alert']}.json" if alerts else None
                        if first and first.exists():
                            repo = json.loads(first.read_text(encoding="utf-8")).get("repo", "")
                    store.execute("upsert_run", (folder.name, operation_id, repo, "", str(folder), 1))
                elif data.get("kind") == "retrieval":
                    session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
                    store.execute("upsert_retrieval", (
                        session["session_id"], operation_id, session["repo"], session["requested_ref"],
                        session["status"], session.get("analysis_id"), str(folder), 1))
                    for finding in session.get("findings", []):
                        store.execute("upsert_finding", (
                            session["session_id"], finding["alert_number"], finding["repo"],
                            finding.get("instance_ref") or "", finding.get("analysis_id"),
                            f"finding:{session['session_id']}:{finding['alert_number']}"))
                else:
                    continue
                store.execute("upsert_failure",
                              (operation_id, data.get("kind", ""), str(folder), data.get("error", "")))
                store.execute("mark_failure_reconciled", (operation_id,))
                data["reconciled"] = True
                path.write_text(json.dumps(data, indent=2), encoding="utf-8")
                done += 1
            except Exception:
                continue
    return done
