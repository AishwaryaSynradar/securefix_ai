"""GitHub REST calls used by SecureFix. No merge endpoint is implemented on purpose."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# In-memory buffer for the downloaded tarball.
import io
# Delete an old workspace folder before extracting.
import shutil
# Use the operating system trust store while still verifying certificates.
import ssl
# Extract the repository tarball.
import tarfile
# Wait between retries.
import time
# Filesystem paths.
from pathlib import Path
# Parse redirect targets without following them automatically.
from urllib.parse import urljoin, urlsplit

# HTTP client for the GitHub REST API.
import requests
from requests.adapters import HTTPAdapter


# Raised for any failed GitHub call; carries the HTTP status when there is one.
class GitHubError(RuntimeError):
    # Store the message and optional HTTP status code.
    def __init__(self, message: str, status: int | None = None):
        # Normal exception message.
        super().__init__(message)
        # HTTP status (None for network errors).
        self.status = status


# Responses that usually succeed when a read is tried again.
_TRANSIENT = {502, 503, 504}
# GitHub serves repository archives from this host after the API redirect.
_ARCHIVE_HOST = "codeload.github.com"
# Longest pause the client will sit through; a longer rate limit is reported instead.
_MAX_WAIT_S = 60.0


# True when GitHub refused the request because of a rate limit (the request was not processed).
def _rate_limited(resp) -> bool:
    # 429 is always a rate limit.
    if resp.status_code == 429:
        # Rate limited.
        return True
    # A 403 can be a rate limit or a missing permission; headers and text tell them apart.
    return resp.status_code == 403 and (
        "retry-after" in resp.headers or resp.headers.get("x-ratelimit-remaining") == "0"
        or "rate limit" in resp.text.lower())


# Seconds to wait before trying again.
def _retry_delay(resp, attempt: int) -> float:
    # GitHub may say exactly how long.
    if "retry-after" in resp.headers:
        # Use its value.
        return float(resp.headers["retry-after"])
    # Primary rate limit: wait until the reset time.
    if resp.headers.get("x-ratelimit-remaining") == "0" and "x-ratelimit-reset" in resp.headers:
        # Seconds from now until the reset.
        return max(1.0, float(resp.headers["x-ratelimit-reset"]) - time.time())
    # Otherwise back off: 1, 2, 4 seconds.
    return float(2 ** attempt)


# Plain-language cause for common failures.
def _hint(status: int, method: str, limited: bool) -> str:
    # Rate limit.
    if limited:
        # Say so.
        return " (GitHub rate limit reached; try again later)"
    # Bad or expired token.
    if status == 401:
        # Say so.
        return " (GITHUB_TOKEN is invalid or expired)"
    # Missing permission; GitHub answers 404 to writes on repositories the token cannot change.
    if status == 403 or (status == 404 and method != "GET"):
        # Say what to check.
        return " (blocked: check that GITHUB_TOKEN has access and permissions for this repository)"
    # No extra advice.
    return ""


# Verify HTTPS with the OS trust store. Certificate checks stay on.
class _VerifiedHTTPS(HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["ssl_context"] = ssl.create_default_context()
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        proxy_kwargs["ssl_context"] = ssl.create_default_context()
        return super().proxy_manager_for(proxy, **proxy_kwargs)


# Thin wrapper around the GitHub REST endpoints SecureFix needs.
class GitHubClient:
    # Create an authenticated session; fails fast without a token.
    def __init__(self, token: str, api_url: str = "https://api.github.com", timeout_s: float = 30.0,
                 # Retry limit; `sleep` is injectable so tests do not really wait.
                 max_retries: int = 3, sleep=time.sleep):
        # Every call needs a token, so stop early with a clear message.
        if not token:
            # Report the missing token.
            raise GitHubError("GITHUB_TOKEN is not set")
        # Base URL without a trailing slash.
        self.api_url = api_url.rstrip("/")
        # Timeout for each HTTP request.
        self.timeout_s = timeout_s
        # Retries after the first try.
        self.max_retries = max_retries
        # Waits between retries.
        self.sleep = sleep
        # Reuse one connection pool for all calls.
        self.session = requests.Session()
        # Keep TLS verification on and trust the operating system certificate store.
        self.session.mount("https://", _VerifiedHTTPS())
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
        # Only reads are safe to repeat after a network or server error (a write may already have happened).
        is_read = method == "GET"
        # First try plus retries.
        for attempt in range(self.max_retries + 1):
            # Whether another try is allowed.
            more = attempt < self.max_retries
            # Network problems are caught here.
            try:
                # Perform the request.
                resp = self.session.request(
                    # HTTP method, full URL, extra headers and timeout.
                    method, f"{self.api_url}{path}", headers=headers, timeout=self.timeout_s,
                    allow_redirects=False, **kwargs
                )
                # Follow only HTTPS redirects on the API host, or a GET archive redirect to GitHub's download host.
                if resp.status_code in (301, 302, 303, 307, 308):
                    target = urljoin(f"{self.api_url}{path}", resp.headers.get("Location", ""))
                    parts = urlsplit(target)
                    api_host = urlsplit(self.api_url).hostname
                    archive = method == "GET" and parts.hostname == _ARCHIVE_HOST
                    if (not target or parts.scheme != "https" or parts.username or parts.password
                            or parts.port not in (None, 443) or (parts.hostname != api_host and not archive)):
                        raise GitHubError(f"{method} {path} redirected to an unexpected host", resp.status_code)
                    # The archive URL is already signed. Do not send the GitHub token to the download host.
                    follow_headers = {**headers, "Authorization": None} if archive else headers
                    resp = self.session.request(
                        method, target, headers=follow_headers, timeout=self.timeout_s,
                        allow_redirects=False, **kwargs
                    )
                    if resp.status_code in (301, 302, 303, 307, 308):
                        raise GitHubError(f"{method} {path} redirected again", resp.status_code)
            # Connection error, timeout, DNS failure, etc.
            except requests.RequestException as exc:
                # Retry reads.
                if is_read and more:
                    # Back off.
                    self.sleep(2 ** attempt)
                    # Try again.
                    continue
                # Wrap it with the method and path for context.
                raise GitHubError(f"{method} {path} failed: {exc}") from exc
            # Successful response.
            if resp.status_code < 400:
                # Done.
                return resp
            # Rate limits reject the request, so any method can be repeated.
            limited = _rate_limited(resp)
            # Retry rate limits, and temporary server errors on reads.
            if more and (limited or (is_read and resp.status_code in _TRANSIENT)):
                # How long to pause.
                delay = _retry_delay(resp, attempt)
                # Only wait for short pauses.
                if delay <= _MAX_WAIT_S:
                    # Pause.
                    self.sleep(delay)
                    # Try again.
                    continue
            # Include the status, the likely cause and the start of the body.
            raise GitHubError(
                # Message and status code.
                f"{method} {path} -> {resp.status_code}{_hint(resp.status_code, method, limited)}: {resp.text[:300]}",
                resp.status_code,
            )
        # Only reachable with a negative retry limit.
        raise GitHubError(f"{method} {path} failed: no attempt was made")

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

    # Read repository metadata used to validate a connected source.
    def get_repository(self, repo: str) -> dict:
        return self._get_json(f"/repos/{repo}")

    # List branch names for a repository.
    def list_branches(self, repo: str) -> list[str]:
        return [item["name"] for item in self._paginate(f"/repos/{repo}/branches")]

    # List CodeQL analyses (one per scanned commit and category).
    def list_analyses(self, repo: str, ref: str | None = None, tool_name: str = "CodeQL") -> list[dict]:
        # Analyses for the ref, newest first. The endpoint filters analysis records, not alerts.
        return self._paginate(f"/repos/{repo}/code-scanning/analyses", ref=ref, tool_name=tool_name)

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

    # The commit a branch points to, or None when the branch does not exist.
    def find_branch(self, repo: str, branch: str) -> str | None:
        try:
            return self.get_branch_sha(repo, branch)
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise

    # Create a commit object and return its SHA.
    def _commit(self, repo: str, tree: str, parent: str, message: str) -> str:
        return self._request("POST", f"/repos/{repo}/git/commits",
                             json={"message": message, "tree": tree, "parents": [parent]}).json()["sha"]

    # Tree of a commit.
    def _tree(self, repo: str, sha: str) -> str:
        return self._get_json(f"/repos/{repo}/git/commits/{sha}")["tree"]["sha"]

    # Move a branch forward without forcing, and only from the commit the caller saw.
    def fast_forward(self, repo: str, branch: str, expected: str, sha: str) -> None:
        head = self.get_branch_sha(repo, branch)
        if head != expected:
            raise GitHubError(f"branch {branch} moved from {expected[:7]} to {head[:7]}")
        self._request("PATCH", f"/repos/{repo}/git/refs/heads/{branch}", json={"sha": sha, "force": False})

    # Relationship between two commits or branches.
    def compare(self, repo: str, base: str, head: str) -> dict:
        return self._get_json(f"/repos/{repo}/compare/{base}...{head}")

    # File paths at one commit, used for language detection without executing code.
    def list_paths(self, repo: str, sha: str) -> tuple[list[str], bool]:
        listing = self._get_json(f"/repos/{repo}/git/trees/{self._tree(repo, sha)}", recursive=1)
        paths = [entry["path"] for entry in listing.get("tree", []) if entry.get("type") == "blob"]
        return paths, bool(listing.get("truncated"))

    # Read one pull request. This never merges.
    def get_pull(self, repo: str, number: int) -> dict:
        return self._get_json(f"/repos/{repo}/pulls/{number}")

    # Reviews on one pull request. This never approves or merges.
    def list_pull_reviews(self, repo: str, number: int) -> list[dict]:
        return self._paginate(f"/repos/{repo}/pulls/{number}/reviews")

    # Commit new file contents on top of `base_sha`, creating the branch only if it does not exist.
    def commit_to_branch(self, repo: str, base_sha: str, branch: str, files: dict[str, str],
                         message: str) -> str:
        head = self.find_branch(repo, branch)
        if head is not None and head != base_sha:
            raise GitHubError(f"branch {branch} moved from {base_sha[:7]} to {head[:7]}")
        # Tree (folder snapshot) of the base commit.
        base_tree = self._tree(repo, base_sha)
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
        commit = self._commit(repo, tree, base_sha, message)
        if head is None:
            self._request("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
        else:
            self.fast_forward(repo, branch, base_sha, commit)
        # Return the new commit SHA.
        return commit

    # Add a commit that brings back the contents of `source_sha`.
    def restore_branch(self, repo: str, branch: str, head_sha: str, source_sha: str, message: str) -> str:
        commit = self._commit(repo, self._tree(repo, source_sha), head_sha, message)
        self.fast_forward(repo, branch, head_sha, commit)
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

    # The open pull request from `head` into `base`, if any.
    def find_open_pull(self, repo: str, head: str, base: str) -> dict | None:
        owner = repo.split("/")[0]
        found = self._get_json(f"/repos/{repo}/pulls", state="open", head=f"{owner}:{head}", base=base)
        return found[0] if found else None

    # Change the title and body of a pull request.
    def update_pull(self, repo: str, number: int, title: str, body: str) -> dict:
        return self._request("PATCH", f"/repos/{repo}/pulls/{number}", json={"title": title, "body": body}).json()
