import json
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.github.client import GitHubError
from securefix.github.urls import GitHubUrlError, normalize_ref
from test_api import H, make_settings, wire
from test_repositories import FIXTURE, FakeGH, add, app_for, enable_memory_mysql, mysql_settings
from view_support import seed_db, viewing_client, write_run, write_verified_session

PAGE = (Path(__file__).resolve().parents[1] / "securefix" / "web" / "index.html").read_text(encoding="utf-8")
SAVED = (
    "/api/overview", "/api/alerts", "/api/retrievals/latest", "/api/history", "/api/runs",
    "/api/pulls", "/api/intelligence", "/api/compare", "/api/audit", "/api/languages",
    "/api/alerts/1/investigation", "/api/runs/run-a", "/api/runs/run-a/alerts/1",
    "/api/runs/run-a/alerts/1/patch",
)


class CountingGH(FakeGH):
    def list_alerts(self, repo, ref=None):
        self.calls.append(("alerts", repo, ref))
        return super().list_alerts(repo, ref)

    def get_pull(self, repo, number):
        self.calls.append(("pull", repo, number))
        raise AssertionError("viewing must not look up pull requests")


def two_repos(tmp_path, monkeypatch):
    gh = CountingGH()
    client, settings, db, github, first = viewing_client(tmp_path, monkeypatch, gh=gh)
    second = add(client, "https://github.com/other/repo", "main").json()["id"]
    write_verified_session(settings, db, "s-or", "o/r", "refs/heads/main", findings=[{
        "repo": "o/r", "alert_number": 1, "instance_ref": "refs/heads/main", "session_id": "s-or",
        "rule_id": "py/or", "severity": "high", "path": "a.py", "line": 1,
    }])
    write_verified_session(settings, db, "s-other", "other/repo", "refs/heads/main", findings=[{
        "repo": "other/repo", "alert_number": 1, "instance_ref": "refs/heads/main", "session_id": "s-other",
        "rule_id": "py/other", "severity": "low", "path": "b.py", "line": 2,
    }])
    write_run(settings, db, "run-a", "o/r", "refs/heads/main")
    write_run(settings, db, "run-b", "other/repo", "refs/heads/main")
    return client, settings, db, github, first, second


def test_same_branch_rules():
    def same_branch(left, right):
        if not isinstance(left, str) or not isinstance(right, str) or not left.strip() or not right.strip():
            return False
        try:
            return normalize_ref(left) == normalize_ref(right)
        except GitHubUrlError:
            return False

    assert same_branch("main", "refs/heads/main")
    assert not same_branch("main", "mainline")
    assert not same_branch("main", "refs/heads/main-fix")
    assert not same_branch("", "main")
    assert not same_branch(None, "main")
    assert not same_branch(" ", "refs/heads/main")


def test_default_view_is_connected_and_switch_does_not_select(tmp_path, monkeypatch):
    client, settings, db, github, first, second = two_repos(tmp_path, monkeypatch)
    overview = client.get("/api/overview").json()
    assert overview["repository_id"] == first
    assert overview["is_connected"] is True
    viewed = client.get(f"/api/overview?repository_id={second}").json()
    assert viewed["repository"] == "other/repo"
    assert viewed["is_connected"] is False
    assert client.get("/api/repositories").json()["selected_repository_id"] == first
    assert db["settings"]["selected_repository_id"] == str(first)
    assert client.get("/api/config").json()["connected_repo"] == "o/r"


def test_invalid_ids_rejected_on_every_saved_endpoint(tmp_path, monkeypatch):
    client, _settings, _db, _gh, first, _second = two_repos(tmp_path, monkeypatch)
    for path in SAVED:
        joiner = "&" if "?" in path else "?"
        missing = client.get(f"{path}{joiner}repository_id=999")
        assert missing.status_code == 404, path
        assert missing.json()["detail"] == "Repository not found."
        leaked = client.get(f"{path}{joiner}repository_id={first}")
        assert leaked.status_code != 200 or "other/repo" not in leaked.text


def test_no_connected_or_viewed_repository_is_empty(tmp_path, monkeypatch):
    client, _settings, _db, _gh = app_for(tmp_path, monkeypatch)
    empty = client.get("/api/overview")
    assert empty.status_code == 404
    assert empty.json()["detail"] == "Select a repository."
    targeted = TestClient(create_app(make_settings(tmp_path)), base_url="http://127.0.0.1")
    unavailable = targeted.get("/api/overview")
    assert unavailable.status_code == 503


def test_records_stay_on_the_viewed_repository_and_branch(tmp_path, monkeypatch):
    client, settings, db, _gh, first, second = two_repos(tmp_path, monkeypatch)
    third = seed_db(db, "o/r-dev", "refs/heads/dev", selected=False)
    write_verified_session(settings, db, "s-dev", "o/r-dev", "refs/heads/dev")
    write_verified_session(settings, db, "s-blank", "o/r", "", findings=[{
        "repo": "o/r", "alert_number": 9, "instance_ref": "", "session_id": "s-blank",
        "rule_id": "py/blank", "severity": "low", "path": "z.py", "line": 9,
    }])
    write_verified_session(settings, db, "s-or-dev", "o/r", "refs/heads/dev", findings=[{
        "repo": "o/r", "alert_number": 4, "instance_ref": "refs/heads/dev", "session_id": "s-or-dev",
        "rule_id": "py/devbranch", "severity": "low", "path": "d.py", "line": 4,
    }])
    alerts = client.get(f"/api/alerts?repository_id={first}").json()
    assert [row["rule_id"] for row in alerts] == ["py/or"]
    other = client.get(f"/api/alerts?repository_id={second}").json()
    assert [row["rule_id"] for row in other] == ["py/other"]
    history = client.get(f"/api/history?repository_id={first}").json()
    assert {row["repo"] for row in history["retrievals"]} == {"o/r"}
    assert {row["run_id"] for row in history["runs"]} == {"run-a"}
    runs = client.get(f"/api/runs?repository_id={second}").json()
    assert [row["run_id"] for row in runs] == ["run-b"]
    assert client.get(f"/api/runs/run-a?repository_id={second}").status_code == 404
    assert client.get(f"/api/runs/run-a/alerts/1?repository_id={second}").status_code == 404
    assert client.get(f"/api/runs/run-a/alerts/1/patch?repository_id={second}").status_code == 404
    assert client.get(f"/api/overview?repository_id={third}").json()["retrieval"]["repo"] == "o/r-dev"


def test_similar_branch_names_do_not_match(tmp_path, monkeypatch):
    client, settings, db, github, first = viewing_client(tmp_path, monkeypatch)
    seed_db(db, "near/repo", "refs/heads/mainline", selected=False)
    near = next(row["id"] for row in db["sources"].values() if row["repo"] == "near/repo")
    write_verified_session(settings, db, "s-main", "o/r", "refs/heads/main")
    write_verified_session(settings, db, "s-line", "near/repo", "refs/heads/mainline", findings=[{
        "repo": "near/repo", "alert_number": 2, "instance_ref": "refs/heads/mainline",
        "session_id": "s-line", "rule_id": "py/line", "severity": "medium", "path": "c.py", "line": 3,
    }])
    alerts = client.get(f"/api/alerts?repository_id={first}").json()
    assert [row["number"] for row in alerts] == [1]
    other = client.get(f"/api/alerts?repository_id={near}").json()
    assert [row["rule_id"] for row in other] == ["py/line"]


def test_run_requires_agreeing_identity(tmp_path, monkeypatch):
    client, settings, db, _gh, first = viewing_client(tmp_path, monkeypatch)
    write_run(settings, db, "good", "o/r")
    folder = write_run(settings, db, "bad", "o/r")
    (folder / "alert-1.json").write_text(json.dumps({"repo": "other/repo", "attempts": []}), encoding="utf-8")
    listed = [row["run_id"] for row in client.get("/api/runs").json()]
    assert listed == ["good"]
    assert client.get("/api/runs/bad").status_code == 404
    assert client.get("/api/runs/good").status_code == 200


def test_findings_follow_session_not_instance_ref(tmp_path, monkeypatch):
    client, settings, db, _gh, first = viewing_client(tmp_path, monkeypatch)
    write_verified_session(settings, db, "old", "o/r", created="2026-01-01T00:00:00+00:00", findings=[{
        "repo": "o/r", "alert_number": 1, "instance_ref": "refs/heads/other", "session_id": "old",
        "rule_id": "py/old", "severity": "low", "path": "old.py", "line": 1,
    }])
    write_verified_session(settings, db, "new", "o/r", created="2026-01-02T00:00:00+00:00", findings=[
        {"repo": "o/r", "alert_number": 2, "instance_ref": "refs/heads/feature", "session_id": "new",
         "rule_id": "py/new", "severity": "high", "path": "new.py", "line": 2},
        {"repo": "o/r", "alert_number": 3, "instance_ref": "refs/heads/main", "session_id": "old",
         "rule_id": "py/leak", "severity": "high", "path": "leak.py", "line": 3},
    ])
    alerts = client.get("/api/alerts").json()
    assert [row["rule_id"] for row in alerts] == ["py/new"]


def test_investigation_requires_saved_ownership(tmp_path, monkeypatch):
    client, settings, db, github, first, second = two_repos(tmp_path, monkeypatch)
    folder = settings.runs_dir / "run-a"
    (folder / "context-1.json").write_text(json.dumps({
        "repo": "o/r", "base_ref": "refs/heads/main",
        "alert": {"number": 1, "rule_id": "py/or", "message": "saved"},
        "data_flow": [{"kind": "sink"}], "code_context": [],
    }), encoding="utf-8")
    saved = client.get("/api/alerts/1/investigation")
    assert saved.status_code == 200 and saved.json()["context_source"] == "saved"
    assert saved.json()["repo"] == "o/r"
    other = client.get(f"/api/alerts/1/investigation?repository_id={second}")
    assert other.status_code == 200
    assert other.json()["repo"] == "other/repo"
    missing = client.get("/api/alerts/8/investigation")
    assert missing.status_code == 404
    leaked = client.get(f"/api/alerts/8/investigation?repository_id={second}")
    assert leaked.status_code == 404
    other_only = settings.runs_dir / "run-b" / "context-5.json"
    other_only.write_text(json.dumps({
        "repo": "other/repo", "base_ref": "refs/heads/main",
        "alert": {"number": 5, "rule_id": "py/other"}, "data_flow": [], "code_context": [],
    }), encoding="utf-8")
    (settings.runs_dir / "run-b" / "alert-5.json").write_text(json.dumps({"repo": "other/repo"}), encoding="utf-8")
    summary = json.loads((settings.runs_dir / "run-b" / "summary.json").read_text(encoding="utf-8"))
    summary.append({"alert": 5, "final_status": "FAILED"})
    (settings.runs_dir / "run-b" / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    assert client.get("/api/alerts/5/investigation").status_code == 404
    assert client.get(f"/api/alerts/5/investigation?repository_id={second}").status_code == 200
    assert not any(call[0] == "alerts" for call in github.calls)


class IssueGH(FakeGH):
    def get_alert(self, repo, number):
        self.calls.append(("alert", repo, number))
        alert = json.loads(json.dumps(FIXTURE))
        alert["number"] = number
        return alert

    def get_file(self, repo, path, ref):
        self.calls.append(("file", repo, path))
        return "\n".join(f"line {n}" for n in range(1, 40)) + "\n"

    def get_analysis_sarif(self, repo, analysis_id):
        raise GitHubError("SARIF unavailable", 404)


def test_opening_a_retrieved_alert_loads_code_without_starting_a_fix(tmp_path, monkeypatch):
    gh = IssueGH()
    client, settings, db, github, first = viewing_client(tmp_path, monkeypatch, gh=gh)
    write_verified_session(settings, db, "s1")
    github.calls.clear()
    loaded = client.get("/api/alerts/1/investigation")
    assert loaded.status_code == 200
    body = loaded.json()
    assert body["context_source"] == "github"
    assert body["alert"]["message"]
    assert body["code_context"] and body["code_context"][0]["content"]
    assert "does not start a fix" in body["note"]
    assert any(call[0] == "alert" for call in github.calls)
    assert db["runs"] == {}
    assert client.get("/api/config").json()["active_run"] is None
    github.calls.clear()
    again = client.get("/api/alerts/1/investigation")
    assert again.status_code == 200 and again.json()["context_source"] == "saved"
    assert github.calls == []
    missing = client.get("/api/alerts/8/investigation")
    assert missing.status_code == 404
    assert github.calls == []


def test_retrieve_uses_connected_repo_and_ignores_view(tmp_path, monkeypatch):
    gh = CountingGH()
    client, settings, db, github, first, second = two_repos(tmp_path, monkeypatch)
    github.calls.clear()
    session = client.post(f"/api/retrievals?repository_id={second}", json={}, headers=H).json()
    assert session["repo"] == "o/r"
    assert any(call[0] == "alerts" and call[1] == "o/r" for call in github.calls)
    assert client.get("/api/repositories").json()["selected_repository_id"] == first
    db["settings"].pop("selected_repository_id")
    refused = client.post("/api/retrievals", json={}, headers=H)
    assert refused.status_code == 400
    bare = TestClient(create_app(mysql_settings(tmp_path)), base_url="http://127.0.0.1")
    # Memory MySQL is still patched, but nothing is connected and TARGET is unused.
    assert bare.post("/api/retrievals", json={}, headers=H).status_code == 400


def test_ai_fix_authorization_ignores_viewing(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    wire(monkeypatch, settings)
    db = enable_memory_mysql(monkeypatch)
    first = seed_db(db, "o/r", "refs/heads/main")
    second = seed_db(db, "other/repo", "refs/heads/main", selected=False)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    ok = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert ok.status_code == 200
    viewed = client.get(f"/api/overview?repository_id={second}")
    assert viewed.status_code == 200
    again = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert again.status_code == 200
    db["settings"]["selected_repository_id"] = str(second)
    denied = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert denied.status_code == 403
    client.get(f"/api/overview?repository_id={first}")
    still = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert still.status_code == 403
    db["settings"]["selected_repository_id"] = str(first)
    db["sources"][first]["branch"] = "refs/heads/dev"
    branch = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert branch.status_code == 403


def test_unavailable_states_are_not_zero(tmp_path, monkeypatch):
    client, settings, db, _gh, first = viewing_client(tmp_path, monkeypatch)
    overview = client.get("/api/overview").json()
    assert overview["availability"] == "not_retrieved"
    assert overview["severity"] is None and overview["saved_runs"] is None
    assert client.get("/api/languages").status_code == 404
    assert client.get("/api/languages").json()["detail"] == "Language data unavailable."
    assert client.get("/api/compare").json()["detail"] == "Two retrieval sessions are required for comparison."
    write_verified_session(settings, db, "empty", findings=[])
    zero = client.get("/api/overview").json()
    assert zero["severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    db["sources"][first]["branch"] = None
    unknown = client.get("/api/overview").json()
    assert unknown["availability"] == "branch_unavailable"
    assert unknown["severity"] is None
    assert client.get("/api/alerts").json()["detail"] == "Branch information unavailable."


def test_saved_views_do_not_call_github(tmp_path, monkeypatch):
    gh = CountingGH()
    client, settings, db, github, first = viewing_client(tmp_path, monkeypatch, gh=gh)
    write_verified_session(settings, db, "s1")
    write_run(settings, db, "run-a", pr="https://github.com/o/r/pull/4")
    github.calls.clear()
    for path in ("/api/overview", "/api/alerts", "/api/retrievals/latest", "/api/history", "/api/runs",
                 "/api/pulls", "/api/intelligence", "/api/audit", "/api/languages",
                 "/api/alerts/1/investigation", "/api/runs/run-a", "/api/runs/run-a/alerts/1"):
        response = client.get(path)
        assert response.status_code in {200, 404}, path
    assert github.calls == []
    pulls = client.get("/api/pulls").json()
    assert pulls[0]["lookup_status"] == "unavailable"
    assert pulls[0]["human_approved"] is None and pulls[0]["merged"] is None


def test_frontend_viewing_contract():
    assert 'id="view-repo"' in PAGE
    assert 'id="view-repo-search"' in PAGE
    assert "branch unavailable" in PAGE
    assert 'securefix-viewed-repository' in PAGE
    assert "let viewChosen = false;" in PAGE
    assert "if (!viewChosen)" in PAGE
    assert "viewedId = connectedId;" in PAGE
    assert "viewChosen = true;" in PAGE
    assert "viewChosen = false;" in PAGE
    assert "No saved retrieval yet for the viewed repository and branch." in PAGE
    assert "Choose a saved repository to view its saved details." in PAGE
    assert "securefix-selected" in PAGE
    assert "pageGeneration" in PAGE
    assert "repository_id=" in PAGE
    assert "Live retrieval operates on the connected repository" in PAGE
    assert "AI Fix operates on the connected authorized repository" in PAGE
    assert "Viewing another repository does not change that authorization" in PAGE
    assert "Check what is wrong and the current code first." in PAGE
    assert "Start AI Fix only if you want a proposed change." in PAGE
    assert "innerHTML" not in PAGE
    assert 'select.disabled = !facts.connected || viewingOther' in PAGE or "button.disabled = !facts.connected || viewingOther" in PAGE
    assert "start.disabled = facts.readOnly || !blocks.length" in PAGE
    assert "/select" not in PAGE.split("view-repo")[1][:800]
