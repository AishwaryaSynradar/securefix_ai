"""Runtime settings loaded from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _int(name: str, default: int) -> int:
    return int(os.getenv(name, default))


def _float(name: str, default: float) -> float:
    return float(os.getenv(name, default))


@dataclass(frozen=True)
class Settings:
    openai_api_key: str
    openai_model_review: str
    openai_model_fix: str
    github_token: str
    github_api_url: str
    target_repo: str
    target_ref: str
    max_attempts: int
    triage_confidence_threshold: float
    max_files_changed: int
    max_changed_lines: int
    codeql_timeout_s: int
    codeql_poll_s: int
    sandbox_image: str
    runs_dir: Path
    workspaces_dir: Path


def load_settings() -> Settings:
    load_dotenv()
    return Settings(
        openai_api_key=os.getenv("OPENAI_API_KEY", ""),
        openai_model_review=os.getenv("OPENAI_MODEL_REVIEW", "gpt-4o"),
        openai_model_fix=os.getenv("OPENAI_MODEL_FIX", "gpt-4o-mini"),
        github_token=os.getenv("GITHUB_TOKEN", ""),
        github_api_url=os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/"),
        target_repo=os.getenv("TARGET_REPO", ""),
        target_ref=os.getenv("TARGET_REF", ""),
        max_attempts=min(_int("SECUREFIX_MAX_ATTEMPTS", 3), 3),
        triage_confidence_threshold=_float("SECUREFIX_TRIAGE_CONFIDENCE_THRESHOLD", 0.7),
        max_files_changed=_int("SECUREFIX_MAX_FILES_CHANGED", 3),
        max_changed_lines=_int("SECUREFIX_MAX_CHANGED_LINES", 80),
        codeql_timeout_s=_int("SECUREFIX_CODEQL_TIMEOUT_S", 1200),
        codeql_poll_s=_int("SECUREFIX_CODEQL_POLL_S", 20),
        sandbox_image=os.getenv("SECUREFIX_SANDBOX_IMAGE", "securefix-sandbox:latest"),
        runs_dir=Path(os.getenv("SECUREFIX_RUNS_DIR", "runs")),
        workspaces_dir=Path(os.getenv("SECUREFIX_WORKSPACES_DIR", "workspaces")),
    )
