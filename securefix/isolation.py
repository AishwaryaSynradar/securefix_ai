"""Execution isolation gate. New sources stay blocked until isolation is verified."""

from __future__ import annotations

import shutil
from pathlib import Path

APPROVED = "approved-github-python"


def inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def isolation_status() -> dict:
    docker = bool(shutil.which("docker"))
    return {
        "docker_available": docker,
        "ready_for_new_execution": False,
        "reason": "Only the approved GitHub repository can execute code. Other sources are not enabled.",
    }


def codeql_cli_status() -> dict:
    available = bool(shutil.which("codeql"))
    return {
        "available": available,
        "local_scan": False,
        "reason": (
            "The CodeQL CLI is installed, but SecureFix does not start a local scan."
            if available else
            "The CodeQL CLI is not installed. Local CodeQL scanning is unavailable."
        ),
    }


def assert_execution_allowed(kind: str) -> None:
    if kind != APPROVED:
        raise PermissionError(isolation_status()["reason"])
