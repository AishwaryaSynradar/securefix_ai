"""GitHub REST calls used by SecureFix. No merge endpoint is implemented on purpose."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# In-memory buffer for the downloaded tarball.
import io
# Delete an old workspace folder before extracting.
import shutil
# Extract the repository tarball.
import tarfile
# Filesystem paths.
from pathlib import Path

# HTTP client for the GitHub REST API.
import requests


# Raised for any failed GitHub call; carries the HTTP status when there is one.
class GitHubError(RuntimeError):
    # Store the message and optional HTTP status code.
    def __init__(self, message: str, status: int | None = None):
        # Normal exception message.
        super().__init__(message)
        # HTTP status (None for network errors).
        self.status = status


# Thin wrapper around the GitHub REST endpoints SecureFix needs.
class GitHubClient:
    # Create an authenticated session; fails fast without a token.
    def __init__(self, token: str, api_url: str = "https://api.github.com", timeout_s: float = 30.0):
        # Every call needs a token, so stop early with a clear message.
        if not token:
            # Report the missing token.
            raise GitHubError("GITHUB_TOKEN is not set")
        # Base URL without a trailing slash.
        self.api_url = api_url.rstrip("/")
        # Timeout for each HTTP request.
        self.timeout_s = timeout_s
        # Reuse one connection pool for all calls.
        self.session = requests.Session()
        # Headers sent with every request.
        self.session.headers.update(
            {
                # Token authentication.
                "Authorization": f"Bearer {token}",
                # Default JSON response format.
                "Accept": "application/vnd.github+json",
                # Pin the API version so responses do not change under us.
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )

    # ------------------------------------------------------------------ core

    # Send one HTTP request and raise GitHubError on failure.
    def _request(self, method: str, path: str, *, accept: str | None = None, **kwargs) -> requests.Response:
        # Optional per-request Accept header (e.g. SARIF or raw file content).
        headers = {"Accept": accept} if accept else {}
        # Network problems become GitHubError.
        try:
            # Perform the request.
            resp = self.session.request(
                # HTTP method, full URL, extra headers and timeout.
                method, f"{self.api_url}{path}", headers=headers, timeout=self.timeout_s, **kwargs
            )
        # Connection error, timeout, DNS failure, etc.
        except requests.RequestException as exc:
            # Wrap it with the method and path for context.
            raise GitHubError(f"{method} {path} failed: {exc}") from exc
        # Any 4xx or 5xx response is an error.
        if resp.status_code >= 400:
            # Include the status and the start of the body for debugging.
            raise GitHubError(f"{method} {path} -> {resp.status_code}: {resp.text[:300]}", resp.status_code)
        # Successful response.
        return resp

    # GET a single JSON resource, dropping parameters that are None.
    def _get_json(self, path: str, **params):
        # Send the request and decode the JSON body.
        return self._request("GET", path, params={k: v for k, v in params.items() if v is not None}).json()

    # GET a list endpoint and follow pages until all items are collected.
    def _paginate(self, path: str, **params) -> list[dict]:
        # Drop parameters that are None.
        params = {k: v for k, v in params.items() if v is not None}
        # Ask for the maximum page size unless the caller set one.
        params.setdefault("per_page", 100)
        # Collected items from all pages.
        items: list[dict] = []
        # Start at the first page.
        page = 1
        # Keep fetching until a short page arrives.
        while True:
            # Fetch one page.
            batch = self._request("GET", path, params={**params, "page": page}).json()
            # Add its items.
            items.extend(batch)
            # A page smaller than per_page is the last one.
            if len(batch) < params["per_page"]:
                # Return everything collected.
                return items
            # Move to the next page.
            page += 1

    # --------------------------------------------------------- code scanning

    # List code scanning alerts (open CodeQL alerts by default), optionally for one ref.
    def list_alerts(self, repo: str, state: str | None = "open", ref: str | None = None,
                    tool_name: str = "CodeQL") -> list[dict]:
        # All pages of /code-scanning/alerts.
        return self._paginate(f"/repos/{repo}/code-scanning/alerts", state=state, ref=ref, tool_name=tool_name)

    # Get one alert by number.
    def get_alert(self, repo: str, number: int) -> dict:
        # Single alert resource.
        return self._get_json(f"/repos/{repo}/code-scanning/alerts/{number}")

    # List where an alert appears (per branch); used to check if it is still open on the autofix branch.
    def list_alert_instances(self, repo: str, number: int, ref: str | None = None) -> list[dict]:
        # All pages of the alert's instances.
        return self._paginate(f"/repos/{repo}/code-scanning/alerts/{number}/instances", ref=ref)

    # List CodeQL analyses (one per scanned commit and category).
    def list_analyses(self, repo: str, ref: str | None = None, tool_name: str = "CodeQL") -> list[dict]:
        # First 100 analyses for the ref (newest first), enough for our use.
        return self._get_json(
            # Analyses endpoint with filters.
            f"/repos/{repo}/code-scanning/analyses", ref=ref, tool_name=tool_name, per_page=100
        )

    # Download one analysis as SARIF (this is where CodeQL data-flow paths live).
    def get_analysis_sarif(self, repo: str, analysis_id: int) -> dict:
        # Same endpoint as the analysis, but asking for SARIF output.
        return self._request(
            # The Accept header switches the response format to SARIF.
            "GET", f"/repos/{repo}/code-scanning/analyses/{analysis_id}", accept="application/sarif+json"
        ).json()

    # -------------------------------------------------------------- contents

    # Read one file's text at a specific commit or branch.
    def get_file(self, repo: str, path: str, ref: str) -> str:
        # Ask for the raw file content instead of base64 JSON.
        resp = self._request(
            # Contents endpoint with raw media type.
            "GET", f"/repos/{repo}/contents/{path}", accept="application/vnd.github.raw+json",
            # Commit or branch to read from.
            params={"ref": ref},
        )
        # Decode bytes to text; invalid bytes are replaced instead of crashing.
        return resp.content.decode("utf-8", errors="replace")

    # Download the whole repository at `sha` into `dest` (used as the validation workspace).
    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        """Download the repo at `sha` and extract it into `dest` (top-level folder stripped)."""
        # GitHub returns a .tar.gz of the repository at that commit.
        resp = self._request("GET", f"/repos/{repo}/tarball/{sha}")
        # Start from a clean folder.
        if dest.exists():
            # Remove the old workspace.
            shutil.rmtree(dest)
        # Create the destination folder.
        dest.mkdir(parents=True)
        # Open the tarball from memory.
        with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
            # Members to extract, with paths rewritten.
            members = []
            # Go through every entry in the tarball.
            for member in tar.getmembers():
                # Split the path into parts.
                parts = Path(member.name).parts
                # Skip the top-level folder itself and GitHub's pax header entry.
                if len(parts) < 2:
                    # Nothing to extract for this entry.
                    continue
                # Drop the top-level "owner-repo-sha/" folder from the path.
                member.name = str(Path(*parts[1:]))
                # Keep this entry.
                members.append(member)
            # Extract with the "data" filter, which blocks absolute paths and path traversal.
            tar.extractall(dest, members=members, filter="data")
        # Return the workspace folder.
        return dest

    # ------------------------------------------------------------- git data

    # Get the commit SHA a branch points to.
    def get_branch_sha(self, repo: str, branch: str) -> str:
        # Read the branch ref and return its commit SHA.
        return self._get_json(f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]

    # Create one commit with the given file contents on top of base_sha, and a new branch pointing to it.
    def commit_to_new_branch(self, repo: str, base_sha: str, branch: str, files: dict[str, str],
                             message: str) -> str:
        """Create one commit on top of `base_sha` with the given file contents and a new branch for it."""
        # Tree (folder snapshot) of the base commit.
        base_tree = self._get_json(f"/repos/{repo}/git/commits/{base_sha}")["tree"]["sha"]
        # Existing file modes, so executable files stay executable.
        listing = self._get_json(f"/repos/{repo}/git/trees/{base_tree}", recursive=1)
        modes = {e["path"]: e["mode"] for e in listing.get("tree", []) if e.get("mode") in ("100644", "100755")}
        # New tree = base tree with our changed files replaced.
        tree = self._request(
            # Create a tree object.
            "POST", f"/repos/{repo}/git/trees",
            # Request body.
            json={
                # Start from the base commit's tree.
                "base_tree": base_tree,
                # One entry per changed file.
                "tree": [
                    # Regular file with its new content.
                    {"path": path, "mode": modes.get(path, "100644"), "type": "blob", "content": content}
                    # For every changed file.
                    for path, content in files.items()
                ],
            },
        ).json()["sha"]
        # New commit with that tree and the base commit as its parent.
        commit = self._request(
            # Create a commit object.
            "POST", f"/repos/{repo}/git/commits",
            # Message, tree and parent.
            json={"message": message, "tree": tree, "parents": [base_sha]},
        ).json()["sha"]
        # Create the new branch pointing to the commit (fails if the branch already exists).
        self._request("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
        # Return the new commit SHA.
        return commit

    # --------------------------------------------------------------- actions

    # List GitHub Actions runs for a commit (used to detect a failed CodeQL workflow).
    def list_workflow_runs(self, repo: str, head_sha: str) -> list[dict]:
        # Runs triggered for that commit.
        return self._get_json(f"/repos/{repo}/actions/runs", head_sha=head_sha, per_page=50)["workflow_runs"]

    # ---------------------------------------------------------- pull request

    # Open a DRAFT pull request. There is intentionally no merge method in this client.
    def create_draft_pull(self, repo: str, head: str, base: str, title: str, body: str) -> dict:
        # Create the pull request.
        return self._request(
            # Pulls endpoint.
            "POST", f"/repos/{repo}/pulls",
            # draft=True: a human must review and mark it ready.
            json={"title": title, "head": head, "base": base, "body": body, "draft": True},
        ).json()
