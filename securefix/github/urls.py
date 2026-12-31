"""Validate GitHub repository URLs before any API call."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_OWNER = re.compile(r"^[A-Za-z0-9_.-]+$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+$")


class GitHubUrlError(ValueError):
    """The URL is not an acceptable GitHub repository URL."""


def parse_github_repo_url(url: str) -> str:
    """Return owner/name for an HTTPS github.com repository URL or owner/repo name."""
    if not isinstance(url, str) or not url.strip():
        raise GitHubUrlError("Enter a GitHub repository name or HTTPS URL.")
    value = url.strip()
    if "://" not in value and "/" in value and "github.com" not in value.lower():
        bits = [bit for bit in value.split("/") if bit]
        repo_name = bits[1][:-4] if len(bits) == 2 and bits[1].endswith(".git") else (bits[1] if len(bits) == 2 else "")
        if len(bits) == 2 and _OWNER.match(bits[0]) and repo_name and _REPO.match(repo_name):
            return f"{bits[0]}/{repo_name}"
        raise GitHubUrlError("Enter a GitHub repository name as owner/repo, or an HTTPS URL.")
    parts = urlsplit(value)
    if parts.scheme != "https":
        raise GitHubUrlError("The repository URL must use HTTPS.")
    if parts.username or parts.password:
        raise GitHubUrlError("The repository URL must not include credentials.")
    if parts.hostname != "github.com":
        raise GitHubUrlError("The repository URL host must be github.com.")
    if parts.port is not None:
        raise GitHubUrlError("The repository URL must not include a port.")
    if parts.query or parts.fragment:
        raise GitHubUrlError("The repository URL must not include a query or fragment.")
    path = parts.path[:-1] if parts.path.endswith("/") else parts.path
    bits = [bit for bit in path.split("/") if bit]
    if len(bits) != 2 or path != f"/{bits[0]}/{bits[1]}":
        raise GitHubUrlError("The repository URL path must be /owner/repo.")
    owner, repo = bits
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or not _OWNER.match(owner) or not _REPO.match(repo):
        raise GitHubUrlError("The repository URL path must be /owner/repo.")
    return f"{owner}/{repo}"


def normalize_ref(branch: str) -> str:
    """Turn a branch name or full ref into refs/heads/<branch>."""
    value = (branch or "").strip()
    if not value or value.startswith("refs/pull/") or ".." in value or value.startswith("/"):
        raise GitHubUrlError("Enter a branch name.")
    if value.startswith("refs/heads/"):
        name = value.removeprefix("refs/heads/")
    elif value.startswith("refs/"):
        raise GitHubUrlError("Only branch refs are supported.")
    else:
        name = value
    if not name or name == "/" or name.endswith("/"):
        raise GitHubUrlError("Enter a branch name.")
    return f"refs/heads/{name}"
