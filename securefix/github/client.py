"""GitHub REST calls used by SecureFix. No merge endpoint is implemented on purpose."""

from __future__ import annotations

import io
import shutil
import tarfile
from pathlib import Path

import requests


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class GitHubClient:
    def __init__(self, token: str, api_url: str = "https://api.github.com", timeout_s: float = 30.0):
        if not token:
            raise GitHubError("GITHUB_TOKEN is not set")
        self.api_url = api_url.rstrip("/")
        self.timeout_s = timeout_s
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )

    # ------------------------------------------------------------------ core

    def _request(self, method: str, path: str, *, accept: str | None = None, **kwargs) -> requests.Response:
        headers = {"Accept": accept} if accept else {}
        try:
            resp = self.session.request(
                method, f"{self.api_url}{path}", headers=headers, timeout=self.timeout_s, **kwargs
            )
        except requests.RequestException as exc:
            raise GitHubError(f"{method} {path} failed: {exc}") from exc
        if resp.status_code >= 400:
            raise GitHubError(f"{method} {path} -> {resp.status_code}: {resp.text[:300]}", resp.status_code)
        return resp

    def _get_json(self, path: str, **params):
        return self._request("GET", path, params={k: v for k, v in params.items() if v is not None}).json()

    def _paginate(self, path: str, **params) -> list[dict]:
        params = {k: v for k, v in params.items() if v is not None}
        params.setdefault("per_page", 100)
        items: list[dict] = []
        page = 1
        while True:
            batch = self._request("GET", path, params={**params, "page": page}).json()
            items.extend(batch)
            if len(batch) < params["per_page"]:
                return items
            page += 1

    # --------------------------------------------------------- code scanning

    def list_alerts(self, repo: str, state: str | None = "open", ref: str | None = None,
                    tool_name: str = "CodeQL") -> list[dict]:
        return self._paginate(f"/repos/{repo}/code-scanning/alerts", state=state, ref=ref, tool_name=tool_name)

    def get_alert(self, repo: str, number: int) -> dict:
        return self._get_json(f"/repos/{repo}/code-scanning/alerts/{number}")

    def list_alert_instances(self, repo: str, number: int, ref: str | None = None) -> list[dict]:
        return self._paginate(f"/repos/{repo}/code-scanning/alerts/{number}/instances", ref=ref)

    def list_analyses(self, repo: str, ref: str | None = None, tool_name: str = "CodeQL") -> list[dict]:
        return self._get_json(
            f"/repos/{repo}/code-scanning/analyses", ref=ref, tool_name=tool_name, per_page=100
        )

    def get_analysis_sarif(self, repo: str, analysis_id: int) -> dict:
        return self._request(
            "GET", f"/repos/{repo}/code-scanning/analyses/{analysis_id}", accept="application/sarif+json"
        ).json()

    # -------------------------------------------------------------- contents

    def get_file(self, repo: str, path: str, ref: str) -> str:
        resp = self._request(
            "GET", f"/repos/{repo}/contents/{path}", accept="application/vnd.github.raw+json",
            params={"ref": ref},
        )
        return resp.content.decode("utf-8", errors="replace")

    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        """Download the repo at `sha` and extract it into `dest` (top-level folder stripped)."""
        resp = self._request("GET", f"/repos/{repo}/tarball/{sha}")
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
            members = []
            for member in tar.getmembers():
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                member.name = str(Path(*parts[1:]))
                members.append(member)
            tar.extractall(dest, members=members, filter="data")
        return dest

    # ------------------------------------------------------------- git data

    def get_branch_sha(self, repo: str, branch: str) -> str:
        return self._get_json(f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]

    def commit_to_new_branch(self, repo: str, base_sha: str, branch: str, files: dict[str, str],
                             message: str) -> str:
        """Create one commit on top of `base_sha` with the given file contents and a new branch for it."""
        base_tree = self._get_json(f"/repos/{repo}/git/commits/{base_sha}")["tree"]["sha"]
        tree = self._request(
            "POST", f"/repos/{repo}/git/trees",
            json={
                "base_tree": base_tree,
                "tree": [
                    {"path": path, "mode": "100644", "type": "blob", "content": content}
                    for path, content in files.items()
                ],
            },
        ).json()["sha"]
        commit = self._request(
            "POST", f"/repos/{repo}/git/commits",
            json={"message": message, "tree": tree, "parents": [base_sha]},
        ).json()["sha"]
        self._request("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
        return commit

    # --------------------------------------------------------------- actions

    def list_workflow_runs(self, repo: str, head_sha: str) -> list[dict]:
        return self._get_json(f"/repos/{repo}/actions/runs", head_sha=head_sha, per_page=50)["workflow_runs"]

    # ---------------------------------------------------------- pull request

    def create_draft_pull(self, repo: str, head: str, base: str, title: str, body: str) -> dict:
        return self._request(
            "POST", f"/repos/{repo}/pulls",
            json={"title": title, "head": head, "base": base, "body": body, "draft": True},
        ).json()
