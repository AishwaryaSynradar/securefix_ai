import json
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app

H = {"X-SecureFix": "1"}


def seed_db(db, repo="o/r", branch="refs/heads/main", selected=True, fixing_branch=None):
    row_id = db["next_id"]
    db["next_id"] += 1
    if branch and fixing_branch is None:
        name = branch.removeprefix("refs/heads/")
        fixing_branch = "refs/heads/main" if name != "main" else "refs/heads/dev"
    db["sources"][row_id] = {
        "id": row_id, "repo": repo, "url": f"https://github.com/{repo}", "visibility": "public",
        "branch": branch, "fixing_branch": None if not branch else fixing_branch,
        "default_branch": "main", "validation_status": "validated",
        "validated_at": "2026-01-01", "operation_id": f"source:{repo}", "updated_at": "2026-01-01",
    }
    if selected:
        db["settings"]["selected_repository_id"] = str(row_id)
    return row_id


def seed_connected(client, url="https://github.com/o/r", branch="main"):
    from test_repositories import add
    created = add(client, url, branch)
    assert created.status_code == 200, created.text
    repo_id = created.json()["id"]
    selected = client.post(f"/api/repositories/{repo_id}/select", headers=H)
    assert selected.status_code == 200, selected.text
    return repo_id


def write_verified_session(settings, db, session_id, repo="o/r", ref="refs/heads/main",
                           created="2026-01-01T00:00:00+00:00", findings=None, languages=None):
    findings = findings if findings is not None else [{
        "repo": repo, "alert_number": 1, "instance_ref": ref, "session_id": session_id,
        "rule_id": "py/sql-injection", "severity": "high", "path": "app.py", "line": 4,
    }]
    folder = Path(settings.retrievals_dir) / session_id
    folder.mkdir(parents=True, exist_ok=True)
    session = {
        "session_id": session_id, "repo": repo, "requested_ref": ref, "status": "alerts_retrieved",
        "label": "Existing alerts retrieved", "alert_count": len(findings), "findings": findings,
        "created_at": created, "persistence": "complete", "languages": languages,
    }
    (folder / "session.json").write_text(json.dumps(session), encoding="utf-8")
    db["retrievals"][session_id] = {
        "session_id": session_id, "operation_id": f"retrieval:{session_id}", "repo": repo,
        "requested_ref": ref, "status": "alerts_retrieved", "analysis_id": None,
        "artifact_path": str(folder), "persistence_complete": 1, "created_at": created,
    }
    for finding in findings:
        db["findings"][(session_id, finding["alert_number"])] = {
            "session_id": session_id, "alert_number": finding["alert_number"], "repo": repo,
            "instance_ref": finding.get("instance_ref") or "", "analysis_id": None,
            "operation_id": f"finding:{session_id}:{finding['alert_number']}",
        }
    return session


def write_run(settings, db, run_id, repo="o/r", ref="refs/heads/main", alert=1, status="FAILED", pr=None):
    folder = Path(settings.runs_dir) / run_id
    folder.mkdir(parents=True, exist_ok=True)
    summary = {"alert": alert, "final_status": status}
    if pr:
        summary["pr"] = pr
    (folder / "summary.json").write_text(json.dumps([summary]), encoding="utf-8")
    (folder / f"alert-{alert}.json").write_text(json.dumps({
        "repo": repo, "alert_number": alert, "attempts": [], "final_status": status, "status_reason": status,
    }), encoding="utf-8")
    (folder / f"context-{alert}.json").write_text(json.dumps({
        "repo": repo, "base_ref": ref, "alert": {"number": alert, "rule_id": "py/sql"},
        "data_flow": [], "code_context": [],
    }), encoding="utf-8")
    db["runs"][run_id] = {
        "run_id": run_id, "operation_id": f"run:{run_id}", "repo": repo, "ref_name": ref,
        "json_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }
    return folder


def viewing_client(tmp_path, monkeypatch, gh=None):
    from test_repositories import app_for
    client, settings, db, github = app_for(tmp_path, monkeypatch, gh=gh)
    repo_id = seed_connected(client)
    return client, settings, db, github, repo_id


def connected_app(tmp_path, monkeypatch, wire_fn=None, gate=None):
    from test_repositories import FakeGH, enable_memory_mysql, mysql_settings
    settings = mysql_settings(tmp_path)
    if wire_fn:
        wire_fn(monkeypatch, settings, gate)
    else:
        monkeypatch.setattr("securefix.cli._github", lambda s: FakeGH())
    db = enable_memory_mysql(monkeypatch)
    repo_id = seed_db(db)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    return client, settings, db, repo_id
