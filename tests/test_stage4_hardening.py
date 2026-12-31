import threading
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app
from test_api import H, start_run, wait, wire
from test_repositories import FakeGH, add, app_for, empty_db, enable_memory_mysql, mysql_settings
from view_support import seed_db

PAGE = (Path(__file__).resolve().parents[1] / "securefix" / "web" / "index.html").read_text(encoding="utf-8")


def test_connect_and_select_keep_the_saved_fixing_branch(tmp_path, monkeypatch):
    client, _settings, db, _gh = app_for(tmp_path, monkeypatch, gh=FakeGH())
    repo_id = add(client).json()["id"]
    connected = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H)
    assert connected.status_code == 200
    assert connected.json()["branch"] == "refs/heads/main"
    assert db["sources"][repo_id]["branch"] == "refs/heads/main"
    refused = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "dev"}, headers=H)
    assert refused.status_code == 400
    assert "saved checking branch" in refused.json()["detail"]
    assert db["sources"][repo_id]["branch"] == "refs/heads/main"
    assert db["sources"][repo_id]["fixing_branch"] == "refs/heads/dev"
    selected = client.post(f"/api/repositories/{repo_id}/select", headers=H)
    assert selected.status_code == 200
    assert selected.json()["branch"] == "refs/heads/main"
    assert db["sources"][repo_id]["branch"] == "refs/heads/main"
    assert db["sources"][repo_id]["fixing_branch"] == "refs/heads/dev"
    again = client.post("/api/sources/github", json={"url": "https://github.com/o/r", "branch": "dev"}, headers=H)
    assert again.status_code == 400
    assert db["sources"][repo_id]["branch"] == "refs/heads/main"
    kept = client.post("/api/sources/github", json={"url": "https://github.com/o/r", "branch": "main"}, headers=H)
    assert kept.status_code == 200
    assert db["sources"][repo_id]["branch"] == "refs/heads/main"


def test_edit_is_the_path_that_changes_the_fixing_branch(tmp_path, monkeypatch):
    client, _settings, db, _gh = app_for(tmp_path, monkeypatch, gh=FakeGH())
    repo_id = add(client).json()["id"]
    client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H)
    updated = client.put(f"/api/repositories/{repo_id}", json={"branch": "main", "fixing_branch": "dev"}, headers=H)
    assert updated.status_code == 200 and updated.json()["fixing_branch"] == "refs/heads/dev"
    changed = client.put(f"/api/repositories/{repo_id}", json={"branch": "dev", "fixing_branch": "main"}, headers=H)
    assert changed.status_code == 200 and changed.json()["branch"] == "refs/heads/dev"
    assert changed.json()["fixing_branch"] == "refs/heads/main"
    connected = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "dev"}, headers=H)
    assert connected.status_code == 200
    assert connected.json()["branch"] == "refs/heads/dev"
    assert db["sources"][repo_id]["branch"] == "refs/heads/dev"
    assert db["sources"][repo_id]["fixing_branch"] == "refs/heads/main"


def test_missing_saved_branch_blocks_connect_and_select(tmp_path, monkeypatch):
    db = empty_db()
    db["sources"][1] = {
        "id": 1, "repo": "o/r", "url": "https://github.com/o/r", "visibility": "public",
        "branch": None, "fixing_branch": None, "default_branch": None, "validation_status": None, "validated_at": None,
        "updated_at": "2026-01-01",
    }
    db["next_id"] = 2
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch, db, gh=FakeGH())
    selected = client.post("/api/repositories/1/select", headers=H)
    connected = client.post("/api/repositories/1/validate-connect", json={"branch": "main"}, headers=H)
    github = client.post("/api/sources/github", json={"url": "https://github.com/o/r", "branch": "main"}, headers=H)
    assert selected.status_code == 400 and connected.status_code == 400 and github.status_code == 400
    assert client.get("/api/config").json()["connected_repo"] == ""
    assert db["sources"][1]["branch"] is None
    assert db["sources"][1]["fixing_branch"] is None


def test_viewing_does_not_change_the_connected_repository(tmp_path, monkeypatch):
    client, _settings, db, _gh = app_for(tmp_path, monkeypatch, gh=FakeGH())
    first = add(client).json()["id"]
    second = add(client, "https://github.com/other/repo").json()["id"]
    assert client.post(f"/api/repositories/{first}/select", headers=H).status_code == 200
    viewed = client.get(f"/api/overview?repository_id={second}")
    assert viewed.status_code == 200
    assert viewed.json()["repository"] == "other/repo"
    assert client.get("/api/config").json()["connected_repo"] == "o/r"
    assert db["settings"]["selected_repository_id"] == str(first)
    assert db["sources"][first]["branch"] == "refs/heads/main"


def test_unauthorized_selection_and_connection_are_refused(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    gate = threading.Event()
    wire(monkeypatch, settings, gate)

    class GH(FakeGH):
        def list_alerts(self, repo, ref=None):
            return FakeGH().list_alerts(repo, ref)

    monkeypatch.setattr("securefix.cli._github", lambda s: GH())
    enable_memory_mysql(monkeypatch)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    repo_id = add(client).json()["id"]
    assert client.post(f"/api/repositories/{repo_id}/select").status_code == 403
    assert client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}).status_code == 403
    assert client.post("/api/sources/github", json={"url": "https://github.com/o/r", "branch": "main"}).status_code == 403
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 200
    started = start_run(client, [1])
    assert started.status_code == 202
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 409
    assert client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H).status_code == 409
    gate.set()
    wait(client, started.json()["run_id"])


def test_ai_fix_requires_connected_target_and_saved_fixing_branch(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    wire(monkeypatch, settings)
    db = enable_memory_mysql(monkeypatch)
    first = seed_db(db, "o/r", "refs/heads/main")
    second = seed_db(db, "other/repo", "refs/heads/main", selected=False)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    ok = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert ok.status_code == 200
    mismatch = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/dev", "alerts": [1]}, headers=H)
    assert mismatch.status_code == 403
    db["settings"]["selected_repository_id"] = str(second)
    viewed = client.get(f"/api/overview?repository_id={first}")
    assert viewed.status_code == 200
    denied = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert denied.status_code == 403
    db["settings"]["selected_repository_id"] = str(first)
    db["sources"][first]["branch"] = "refs/heads/dev"
    db["sources"][first]["fixing_branch"] = "refs/heads/main"
    conflict = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert conflict.status_code == 403
    client.get(f"/api/overview?repository_id={second}")
    still = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/dev", "alerts": [1]}, headers=H)
    assert still.status_code != 403
    assert db["sources"][first]["branch"] == "refs/heads/dev"


def test_frontend_stage4_contract():
    assert "nav-group\">Insights" in PAGE
    nav = PAGE.split('<nav class="nav"', 1)[1].split("</nav>", 1)[0]
    labels = [part.split("</span>", 1)[0] for part in nav.split('nav-label">')[1:]]
    assert labels == ["Repository", "Overview", "Retrieve", "Alerts", "Fixes", "Pull requests", "Languages", "History"]
    assert 'href="#/compare"' not in PAGE
    assert 'data-page="compare"' not in PAGE
    assert "async function compare()" not in PAGE
    assert 'href="#/intelligence"' not in PAGE
    assert 'data-page="intelligence"' not in PAGE
    assert "async function intelligence()" not in PAGE
    assert 'h("h2", {}, "Security intelligence")' in PAGE
    assert "/api/intelligence" in PAGE
    assert "Add a repository, choose a checking branch and a Fixing Branch, validate, then connect." in PAGE
    assert "fixing_branch" in PAGE
    assert "Fixing Branch" in PAGE
    assert 'title: "View"' in PAGE and 'title: "Update"' in PAGE and 'title: "Delete"' in PAGE
    assert 'aria-label": `View ${row.repo}`' in PAGE
    assert 'aria-label": `Update ${row.repo}`' in PAGE
    assert 'aria-label": `Delete ${row.repo}`' in PAGE
    assert "Validate and Connect" in PAGE
    assert "repo-link" in PAGE
    assert "Update repository" in PAGE
    assert 'aria-modal' in PAGE
    assert 'role", "dialog"' in PAGE or 'setAttribute("role", "dialog")' in PAGE
    assert "Connected repository:" in PAGE
    assert "facts.connectedRepo" in PAGE and "facts.connectedRef" in PAGE
    assert "authLabel(facts)" in PAGE
    assert "connectedRef || configuredRef" not in PAGE
    assert "Viewing another repository does not change that authorization" in PAGE
    assert "innerHTML" not in PAGE
