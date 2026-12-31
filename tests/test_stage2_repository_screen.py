import threading
from pathlib import Path

from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.github.client import GitHubClient, GitHubError
from securefix.store import HistoryStore
from test_api import H, make_settings, start_run, wait, wire
from test_repositories import FakeGH, add, app_for, enable_memory_mysql, mysql_settings

PAGE = (Path(__file__).resolve().parents[1] / "securefix" / "web" / "index.html").read_text(encoding="utf-8")


class BranchGH(FakeGH):
    def __init__(self, branches=None, default_branch="main", visibility="public", error=None):
        super().__init__()
        self.branches = branches if branches is not None else ["zeta", "main", "dev"]
        self.default_branch = default_branch
        self.visibility = visibility
        self.error = error
        self.repo_calls = []

    def get_repository(self, repo):
        self.repo_calls.append(repo)
        if self.error:
            raise self.error
        return {
            "visibility": self.visibility,
            "private": self.visibility == "private",
            "default_branch": self.default_branch,
            "permissions": {"pull": True},
        }

    def list_branches(self, repo):
        self.repo_calls.append(repo)
        if self.error:
            raise self.error
        return list(self.branches)


def discover(client, url="https://github.com/o/r"):
    return client.post("/api/repositories/branches", json={"url": url}, headers=H)


def test_unsaved_branch_discovery_returns_default_branch_and_does_not_save(tmp_path, monkeypatch):
    gh = BranchGH(branches=["zeta", "main"], default_branch="main")
    client, settings, db, _ = app_for(tmp_path, monkeypatch, gh=gh)
    found = discover(client, "https://github.com/o/r.git")
    assert found.status_code == 200
    body = found.json()
    assert body["repo"] == "o/r"
    assert body["default_branch"] == "main"
    assert body["branches"][0] == "zeta"
    assert body["branch_count"] == 2
    assert db["sources"] == {}
    assert client.get("/api/repositories").json()["selected_repository_id"] is None
    assert client.get("/api/config").json()["connected_repo"] == ""
    assert list(Path(settings.retrievals_dir).glob("*/session.json")) == []
    assert "ghsecret" not in found.text


def test_private_repository_branch_discovery(tmp_path, monkeypatch):
    client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH(visibility="private"))
    body = discover(client, "https://github.com/octocat/private-repo").json()
    assert body["visibility"] == "private" and body["repo"] == "octocat/private-repo"
    assert db["sources"] == {}


def test_branch_discovery_errors(tmp_path, monkeypatch):
    cases = [
        (GitHubError("GET /repos/o/r -> 401 (GITHUB_TOKEN is invalid or expired)", 401), 401),
        (GitHubError("GET /repos/o/r -> 404", 404), 404),
        (GitHubError(
            "GET /repos/o/r -> 403 (blocked: check that GITHUB_TOKEN has access and permissions for this repository)",
            403), 403),
        (GitHubError("GET /repos/o/r -> 403 (GitHub rate limit reached; try again later)", 403), 429),
        (GitHubError("GET /repos/o/r -> 429 (GitHub rate limit reached; try again later)", 429), 429),
        (GitHubError("GET /repos/o/r -> 503", 503), 502),
        (GitHubError("GET /repos/o/r failed: connection aborted"), 502),
        (GitHubError("GITHUB_TOKEN is not set"), 401),
    ]
    for error, status in cases:
        client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH(error=error))
        response = discover(client)
        assert response.status_code == status, (error, response.text)
        assert db["sources"] == {}
    client, _settings, _db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    assert discover(client, "https://gitlab.com/o/r").status_code == 400
    empty, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH(branches=[]))
    missing = discover(empty)
    assert missing.status_code == 400 and db["sources"] == {}


def test_saved_repository_branches_do_not_change_saved_or_selected_state(tmp_path, monkeypatch):
    gh = BranchGH(branches=["main", "dev"], default_branch="main")
    client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=gh)
    first = add(client).json()["id"]
    second = add(client, "https://github.com/other/repo").json()["id"]
    client.post(f"/api/repositories/{first}/select", headers=H)
    before = client.get(f"/api/repositories/{first}").json()
    found = client.get(f"/api/repositories/{second}/branches")
    assert found.status_code == 200
    assert found.json()["repo"] == "other/repo"
    assert found.json()["default_branch"] == "main"
    assert found.json()["branches"] == ["main", "dev"]
    assert client.get(f"/api/repositories/{first}").json()["branch"] == before["branch"]
    assert client.get("/api/repositories").json()["selected_repository_id"] == first
    missing = client.get("/api/repositories/999/branches")
    assert missing.status_code == 404
    db["sources"][second]["branch"] = None
    null_branch = client.get(f"/api/repositories/{second}/branches")
    assert null_branch.status_code == 200 and null_branch.json()["saved_branch"] is None
    assert db["sources"][second]["branch"] is None


def test_saved_branch_discovery_github_failure(tmp_path, monkeypatch):
    client, _settings, _db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    repo_id = add(client).json()["id"]
    monkeypatch.setattr("securefix.cli._github", lambda s: BranchGH(error=GitHubError("GET /repos/o/r -> 404", 404)))
    failed = client.get(f"/api/repositories/{repo_id}/branches")
    assert failed.status_code == 404
    assert client.get(f"/api/repositories/{repo_id}").json()["branch"] == "refs/heads/main"


def test_branch_pagination_collects_every_page():
    client = GitHubClient("token", max_retries=0)
    pages = {1: [{"name": f"b{i}"} for i in range(100)], 2: [{"name": "release"}]}

    class Resp:
        status_code = 200
        headers = {}
        text = ""

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    def fake(method, url, headers=None, timeout=None, allow_redirects=None, params=None, **kwargs):
        return Resp(pages[params["page"]])

    client.session.request = fake
    names = client.list_branches("o/r")
    assert names[0] == "b0" and names[-1] == "release" and len(names) == 101


def test_add_requires_branch_and_does_not_connect(tmp_path, monkeypatch):
    client, settings, _db, gh = app_for(tmp_path, monkeypatch, gh=BranchGH())
    missing = client.post("/api/repositories", json={"url": "https://github.com/o/r"}, headers=H)
    bad_branch = client.post("/api/repositories", json={
        "url": "https://github.com/o/r", "branch": "missing", "fixing_branch": "dev",
    }, headers=H)
    created = add(client)
    assert missing.status_code == 400 and "Checking branch" in missing.json()["detail"]
    assert bad_branch.status_code == 400
    assert created.status_code == 200
    assert client.get("/api/repositories").json()["selected_repository_id"] is None
    assert list(Path(settings.retrievals_dir).glob("*/session.json")) == []
    assert not any(call[0] == "alerts" for call in gh.calls)


def test_validate_connect_is_atomic_and_survives_restart(tmp_path, monkeypatch):
    client, settings, db, gh = app_for(tmp_path, monkeypatch, gh=BranchGH())
    repo_id = add(client).json()["id"]
    changed = client.put(f"/api/repositories/{repo_id}", json={"branch": "dev", "fixing_branch": "main"}, headers=H)
    assert changed.status_code == 200
    connected = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "dev"}, headers=H)
    assert connected.status_code == 200
    assert connected.json()["branch"] == "refs/heads/dev"
    assert connected.json()["authorized"] is True and connected.json()["read_only"] is False
    assert client.get("/api/config").json()["connected_ref"] == "refs/heads/dev"
    assert list(Path(settings.retrievals_dir).glob("*/session.json")) == []
    again = TestClient(create_app(settings), base_url="http://127.0.0.1")
    monkeypatch.setattr("securefix.cli._github", lambda s: gh)
    enable_memory_mysql(monkeypatch, db)
    assert again.get("/api/config").json()["connected_repo"] == "o/r"
    failed = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "missing"}, headers=H)
    assert failed.status_code == 400
    assert client.get("/api/config").json()["connected_ref"] == "refs/heads/dev"


def test_validate_connect_github_or_mysql_failure_preserves_selection(tmp_path, monkeypatch):
    client, _settings, _db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    first = add(client).json()["id"]
    second = add(client, "https://github.com/other/repo").json()["id"]
    connected = client.post(f"/api/repositories/{first}/validate-connect", json={"branch": "main"}, headers=H)
    assert connected.status_code == 200
    monkeypatch.setattr(
        "securefix.cli._github",
        lambda s: BranchGH(error=GitHubError("GET /repos/other/repo -> 404", 404)))
    github_failed = client.post(f"/api/repositories/{second}/validate-connect", json={"branch": "main"}, headers=H)
    assert github_failed.status_code == 404
    assert client.get("/api/config").json()["connected_repo"] == "o/r"

    monkeypatch.setattr("securefix.cli._github", lambda s: BranchGH())

    def boom(self, *args, **kwargs):
        raise RuntimeError("write failed")

    monkeypatch.setattr(HistoryStore, "select_repository", boom)
    mysql_failed = client.post(f"/api/repositories/{second}/validate-connect", json={"branch": "main"}, headers=H)
    assert mysql_failed.status_code == 503
    assert client.get("/api/config").json()["connected_repo"] == "o/r"
    assert client.get("/api/overview").json()["connected_repo"] == "o/r"


def test_connected_branch_update_recalculates_authorization(tmp_path, monkeypatch):
    client, _settings, _db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    repo_id = add(client).json()["id"]
    connected = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H)
    assert connected.json()["authorized"] is True
    updated = client.put(f"/api/repositories/{repo_id}", json={"branch": "dev", "fixing_branch": "main"}, headers=H)
    assert updated.status_code == 200
    assert updated.json()["id"] == repo_id
    assert updated.json()["authorized"] is True and updated.json()["read_only"] is False
    assert client.get("/api/config").json()["connected_ref"] == "refs/heads/dev"
    identity = client.put(f"/api/repositories/{repo_id}",
                          json={"url": "https://github.com/other/repo", "branch": "main"}, headers=H)
    assert identity.status_code == 400
    assert client.get(f"/api/repositories/{repo_id}").json()["repo"] == "o/r"


def test_validate_connect_and_mutations_conflict_with_active_run(tmp_path, monkeypatch):
    settings = mysql_settings(tmp_path)
    gate = threading.Event()
    wire(monkeypatch, settings, gate)

    class GH(BranchGH):
        def list_alerts(self, repo, ref=None):
            return FakeGH().list_alerts(repo, ref)

    monkeypatch.setattr("securefix.cli._github", lambda s: GH())
    enable_memory_mysql(monkeypatch)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    repo_id = add(client).json()["id"]
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 200
    started = start_run(client, [1])
    assert started.status_code == 202
    assert add(client, "https://github.com/other/repo").status_code == 409
    assert client.put(f"/api/repositories/{repo_id}", json={"branch": "dev", "fixing_branch": "main"}, headers=H).status_code == 409
    assert client.post(f"/api/repositories/{repo_id}/select", headers=H).status_code == 409
    blocked = client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H)
    assert blocked.status_code == 409
    assert client.delete(f"/api/repositories/{repo_id}", headers=H).status_code == 409
    gate.set()
    wait(client, started.json()["run_id"])


def test_delete_connected_repository_clears_connection(tmp_path, monkeypatch):
    client, _settings, _db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    keep = add(client, "https://github.com/other/repo").json()["id"]
    repo_id = add(client).json()["id"]
    client.post(f"/api/repositories/{repo_id}/validate-connect", json={"branch": "main"}, headers=H)
    deleted = client.delete(f"/api/repositories/{repo_id}", headers=H)
    assert deleted.status_code == 200 and deleted.json()["cleanup"] == "complete"
    assert client.get("/api/config").json()["connected_repo"] == ""
    assert client.get(f"/api/repositories/{keep}").status_code == 200
    client.post(f"/api/repositories/{keep}/validate-connect", json={"branch": "main"}, headers=H)
    other = add(client, "https://github.com/o/extra").json()["id"]
    client.delete(f"/api/repositories/{other}", headers=H)
    assert client.get("/api/config").json()["connected_repo"] == "other/repo"


def test_mysql_unavailable_repository_management(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    monkeypatch.setattr("securefix.cli._github", lambda s: BranchGH())
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    listed = client.get("/api/repositories")
    discovered = discover(client)
    assert listed.status_code == 503
    assert discovered.status_code in (200, 503)
    assert client.get("/api/config").json()["connected_repo"] == ""


def test_frontend_repository_screen_contract():
    assert "Fetch Branches" in PAGE
    assert "branch-combo" in PAGE and 'role: "combobox"' in PAGE
    assert "Search or select a branch" in PAGE
    assert "Search checking branches" not in PAGE
    assert "Validate and Connect" in PAGE
    assert "Add Repository" in PAGE
    assert "GITHUB_TOKEN" in PAGE and "GITHUB_API_URL" in PAGE
    assert "TARGET_REPO" in PAGE
    assert 'id: "add-target-ref"' not in PAGE and 'id: "edit-target-ref"' not in PAGE
    assert 'for: "add-target-ref"' not in PAGE and 'for: "edit-target-ref"' not in PAGE
    assert "Checking branch" in PAGE
    assert "target_ref: checkingBranch(addCheck)" in PAGE
    assert "target_ref: checkingBranch(editCheck)" in PAGE
    assert 'type: "password"' in PAGE
    assert "github_pat_" not in PAGE
    assert "Selecting a repository does not connect it." in PAGE
    assert 'title: "View"' in PAGE and 'title: "Update"' in PAGE and 'title: "Delete"' in PAGE
    assert "createElementNS" in PAGE
    assert "Use Validate and Connect to change the connected repository." in PAGE
    assert PAGE.count('fact("Configured repository"') == 0
    assert PAGE.count('fact("Checking branch"') == 0
    assert 'fact("Connected"' not in PAGE
    assert 'fact("Viewing"' not in PAGE
    assert 'fact("Authorization"' not in PAGE
    assert 'id="view-status"' not in PAGE
    repo_page = PAGE.split("async function repository()", 1)[1].split("function when(", 1)[0]
    assert 'fact("Connected"' not in repo_page
    assert 'fact("Viewing"' not in repo_page
    assert 'fact("Authorization"' not in repo_page
    assert 'fact("Fixing Branch"' not in repo_page
    assert "/validate-connect" in PAGE
    assert 'method: "PUT"' in PAGE or ', "PUT")' in PAGE
    assert '"DELETE"' in PAGE
    assert "X-SecureFix" in PAGE
    assert "Repository management is currently unavailable." in PAGE
    assert "GitHub alerts, branches, and pull requests will not be deleted." in PAGE
    assert "cleanup === \"incomplete\"" in PAGE or "cleanup: \"incomplete\"" in PAGE
    assert "addDiscoveryGeneration" in PAGE and "connectDiscoveryGeneration" in PAGE
    assert "innerHTML" not in PAGE
    assert "(default)" in PAGE
    assert "async function api(path, body, method)" in PAGE
    assert 'api("/api/sources").catch(() => null)' not in PAGE


def test_owner_repo_and_target_ref_can_be_saved(tmp_path, monkeypatch):
    client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    created = client.post("/api/repositories", json={
        "target_repo": "o/r", "target_ref": "refs/heads/main", "fixing_branch": "dev",
        "github_api_url": "https://api.github.com",
    }, headers=H)
    assert created.status_code == 200
    body = created.json()
    assert body["repo"] == "o/r" and body["branch"] == "refs/heads/main"
    assert "github_token" not in body and "ghsecret" not in created.text
    updated = client.put(f"/api/repositories/{body['id']}", json={
        "target_repo": "o/r", "target_ref": "refs/heads/dev", "fixing_branch": "main",
        "github_api_url": "https://api.github.com",
    }, headers=H)
    assert updated.status_code == 200 and updated.json()["branch"] == "refs/heads/dev"
    found = client.post("/api/repositories/branches", json={"target_repo": "o/r"}, headers=H)
    assert found.status_code == 200 and found.json()["repo"] == "o/r"
    assert client.get("/api/config").json()["github_api_url"]
    assert db["sources"][body["id"]]["branch"] == "refs/heads/dev"


def test_branch_discovery_without_a_saved_token_is_unauthorized(tmp_path, monkeypatch):
    client, _settings, db, _ = app_for(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "securefix.cli._github",
        lambda s: GitHubClient("", "https://api.github.com"),
    )
    response = discover(client)
    assert response.status_code == 401
    assert db["sources"] == {}


def test_modal_token_is_used_and_never_returned(tmp_path, monkeypatch):
    gh = BranchGH()
    seen = []

    def factory(token, api_url="https://api.github.com", **_kwargs):
        seen.append((token, api_url))
        return gh

    monkeypatch.setattr("securefix.api.GitHubClient", factory)
    client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=gh)
    secret = "modal-token-secret"
    found = client.post("/api/repositories/branches", json={
        "target_repo": "https://github.com/o/r", "github_token": secret,
        "github_api_url": "https://api.github.com",
    }, headers=H)
    assert found.status_code == 200
    assert secret not in found.text
    created = client.post("/api/repositories", json={
        "target_repo": "o/r", "target_ref": "refs/heads/main", "fixing_branch": "dev",
        "github_token": secret, "github_api_url": "https://api.github.com",
    }, headers=H)
    assert created.status_code == 200 and secret not in created.text
    assert created.json()["github_token_set"] is True
    listed = client.get("/api/repositories")
    assert secret not in listed.text
    repo_id = created.json()["id"]
    updated = client.put(f"/api/repositories/{repo_id}", json={
        "target_repo": "o/r", "target_ref": "refs/heads/main", "fixing_branch": "dev",
        "github_token": "replacement-token", "github_api_url": "https://api.github.com",
    }, headers=H)
    assert updated.status_code == 200 and "replacement-token" not in updated.text
    assert db["sources"][repo_id]["github_token"] == "replacement-token"
    kept = client.put(f"/api/repositories/{repo_id}", json={
        "target_repo": "o/r", "target_ref": "refs/heads/main", "fixing_branch": "dev",
    }, headers=H)
    assert kept.status_code == 200
    assert db["sources"][repo_id]["github_token"] == "replacement-token"
    assert seen and all(item[1] == "https://api.github.com" for item in seen)
    assert db["sources"]


def test_non_github_api_url_is_rejected(tmp_path, monkeypatch):
    client, _settings, db, _ = app_for(tmp_path, monkeypatch, gh=BranchGH())
    bad = client.post("/api/repositories/branches", json={
        "target_repo": "o/r", "github_api_url": "https://evil.test",
    }, headers=H)
    assert bad.status_code == 400
    assert db["sources"] == {}
    http = client.post("/api/repositories", json={
        "target_repo": "o/r", "target_ref": "refs/heads/main", "fixing_branch": "dev",
        "github_api_url": "http://api.github.com",
    }, headers=H)
    assert http.status_code == 400
    assert db["sources"] == {}
