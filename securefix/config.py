"""Runtime settings loaded from environment variables (see .env.example)."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Read environment variables.
import os
# Simple immutable settings container.
from dataclasses import dataclass
# Folder paths for runs and workspaces.
from pathlib import Path

# Loads variables from a local .env file into the environment.
from dotenv import load_dotenv


# Read an integer environment variable, or use the default.
def _int(name: str, default: int) -> int:
    # os.getenv returns a string (or the default), convert it to int.
    return int(os.getenv(name, default))


# Read a float environment variable, or use the default.
def _float(name: str, default: float) -> float:
    # os.getenv returns a string (or the default), convert it to float.
    return float(os.getenv(name, default))


# All runtime settings in one frozen (read-only) object.
@dataclass(frozen=True)
class Settings:
    openai_api_key: str  # OpenAI API key
    openai_model_review: str  # model for the Review Agent
    openai_model_fix: str  # model for the Fix Agent
    github_token: str  # GitHub token
    github_api_url: str  # GitHub REST API base URL
    target_repo: str  # default repository ("owner/name")
    target_ref: str  # branch whose alerts are fixed, e.g. refs/heads/main
    max_attempts: int  # max Fix Agent attempts per alert (capped at 3)
    triage_confidence_threshold: float  # below this, triage goes to human review
    max_files_changed: int  # policy: max files in one fix
    max_changed_lines: int  # policy: max added + removed lines in one fix
    codeql_timeout_s: int  # how long to wait for the CodeQL rescan
    codeql_poll_s: int  # how often to poll for the rescan
    runs_dir: Path  # where audit records are written
    workspaces_dir: Path  # where repositories are downloaded for validation
    autofix_branch: str = "autofix"  # shared branch that receives every fix
    mysql_host: str = ""  # MySQL host; empty means history is unavailable
    mysql_port: int = 3306  # MySQL port
    mysql_user: str = ""  # MySQL user
    mysql_password: str = ""  # MySQL password; never returned by the API
    mysql_database: str = ""  # MySQL database name
    retrievals_dir: Path = Path("retrievals")  # local retrieval-session records
    context_window: int = 15  # lines around each interesting line
    context_max_lines: int = 200  # maximum lines sent per file


# Build Settings from the environment (and .env if present).
def load_settings() -> Settings:
    # Load .env into os.environ (does not override variables that are already set).
    load_dotenv()
    # Create the settings object.
    return Settings(
        # Empty string means "not set"; the OpenAI client reports a clear error later.
        openai_api_key=os.getenv("OPENAI_API_KEY", ""),
        # Stronger model for triage by default.
        openai_model_review=os.getenv("OPENAI_MODEL_REVIEW", "gpt-4o"),
        # Same evaluated model for fixes by default.
        openai_model_fix=os.getenv("OPENAI_MODEL_FIX", "gpt-4o"),
        # Empty string means "not set"; the GitHub client reports a clear error later.
        github_token=os.getenv("GITHUB_TOKEN", ""),
        # Strip a trailing slash so paths can be appended safely.
        github_api_url=os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/"),
        # Default for --repo in the CLI.
        target_repo=os.getenv("TARGET_REPO", ""),
        # Optional ref filter when listing alerts.
        target_ref=os.getenv("TARGET_REF", ""),
        # Never allow more than 3 attempts, even if .env says more.
        max_attempts=min(_int("SECUREFIX_MAX_ATTEMPTS", 3), 3),
        # Review Agent confidence threshold.
        triage_confidence_threshold=_float("SECUREFIX_TRIAGE_CONFIDENCE_THRESHOLD", 0.7),
        # Policy limit on files per fix.
        max_files_changed=_int("SECUREFIX_MAX_FILES_CHANGED", 3),
        # Policy limit on changed lines per fix.
        max_changed_lines=_int("SECUREFIX_MAX_CHANGED_LINES", 80),
        # 20 minutes for CodeQL by default.
        codeql_timeout_s=_int("SECUREFIX_CODEQL_TIMEOUT_S", 1200),
        # Poll every 20 seconds by default.
        codeql_poll_s=_int("SECUREFIX_CODEQL_POLL_S", 20),
        # Audit records folder.
        runs_dir=Path(os.getenv("SECUREFIX_RUNS_DIR", "runs")),
        # Downloaded repositories folder.
        workspaces_dir=Path(os.getenv("SECUREFIX_WORKSPACES_DIR", "workspaces")),
        autofix_branch=os.getenv("SECUREFIX_AUTOFIX_BRANCH") or "autofix",
        mysql_host=os.getenv("MYSQL_HOST", ""),
        mysql_port=_int("MYSQL_PORT", 3306),
        mysql_user=os.getenv("MYSQL_USER", ""),
        mysql_password=os.getenv("MYSQL_PASSWORD", ""),
        mysql_database=os.getenv("MYSQL_DATABASE", ""),
        retrievals_dir=Path(os.getenv("SECUREFIX_RETRIEVALS_DIR", "retrievals")),
        context_window=_int("SECUREFIX_CONTEXT_WINDOW", 15),
        context_max_lines=_int("SECUREFIX_CONTEXT_MAX_LINES", 200),
    )
