"""Local FastAPI service behind the dashboard. Reuses the CLI's pipeline wiring."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Read records and traces.
import json
import shutil
# Validate run ids.
import re
# Background thread and lock.
import threading
# Unique run ids.
import uuid
from datetime import UTC, datetime
# Read the package's dashboard page.
from importlib import resources
# Filesystem paths.
from pathlib import Path
from urllib.parse import urlsplit

# Web framework.
from fastapi import FastAPI, HTTPException, Query, Request
# Only answer requests addressed to localhost (blocks DNS rebinding).
from fastapi.middleware.trustedhost import TrustedHostMiddleware
# Raw HTML and JSON responses.
from fastapi.responses import HTMLResponse, JSONResponse
# Request validation.
from pydantic import BaseModel, ConfigDict, Field

from securefix.github.context import ContextBuilder
from securefix.github.urls import GitHubUrlError, normalize_ref, parse_github_repo_url
from securefix.identity import compare_findings, finding_identity
from securefix.isolation import codeql_cli_status, isolation_status
from securefix.languages import adapter_status, detect_languages, registry
from securefix.outcomes import derive_record_outcome, interpret_pull
from securefix.store import (
    DatabaseUnavailable, HistoryStore, apply_retrieval_verification, normalize_repo, reconcile,
    safe_write_json, verify_retrieval, write_failure,
)

# Shared pipeline wiring.
from securefix import cli
# Settings type.
from securefix.config import Settings
# GitHub error type.
from securefix.github import GitHubClient, GitHubError
# Reuse the alert conversion.
from securefix.github.context import alert_from_api
# LLM error type.
from securefix.llm import LLMError

# Run ids are UUIDs; anything else could be a path.
_RUN_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")

# Pipeline steps shown on the progress screen: (key, title, note).
STEPS = [
    # Step 1: build the AlertContext.
    ("context", "Read alert context", "Loads the alert, its data flow and the surrounding code."),
    # Step 2: pre-fix Review Agent.
    ("triage", "Triage the alert", "The Review Agent decides whether this is a real vulnerability."),
    # Step 3: Fix Agent.
    ("fix", "Generate a fix", "The Fix Agent writes the smallest change that removes the problem."),
    # Step 4: deterministic checks.
    ("validate", "Validate the fix", "Applies the change, runs tests and rescans with CodeQL. May take minutes."),
    # Step 5: post-fix Review Agent.
    ("review", "Review the fix", "The Review Agent checks the changed code and the test results."),
    # Step 6: draft PR.
    ("create_pr", "Open draft PR", "Opens the shared draft pull request, or adds this fix to it."),
]
# Trace event that finishes each orchestrator stage.
_DONE_EVENT = {"triage": "triage", "fix": "fix", "validate": "validate", "review": "review", "create_pr": "pr"}


# Body of a start-run request.
class RunRequest(BaseModel):
    # Reject unknown fields.
    model_config = ConfigDict(extra="forbid")
    alerts: list[int] = Field(min_length=1, max_length=50)  # alert numbers
    repo: str
    ref: str
    confirmation_id: str


class ConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alerts: list[int] = Field(min_length=1, max_length=50)
    repo: str
    ref: str


class ConnectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str | None = None
    target_repo: str | None = None
    branch: str | None = None
    target_ref: str | None = None
    fixing_branch: str | None = None
    github_token: str | None = None
    github_api_url: str | None = None


class RepositoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    branch: str | None = None
    target_ref: str | None = None
    fixing_branch: str | None = None
    url: str | None = None
    target_repo: str | None = None
    github_token: str | None = None
    github_api_url: str | None = None


class BranchDiscoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str | None = None
    target_repo: str | None = None
    github_token: str | None = None
    github_api_url: str | None = None


class ValidateConnectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    branch: str


# Turn an alert's trace into the state of each step.
def progress(events: list[dict], started: bool) -> dict:
    # Every step starts waiting.
    state = {key: "waiting" for key, _, _ in STEPS}
    # Optional detail per step.
    detail = {key: "" for key, _, _ in STEPS}
    # Current attempt and final status.
    attempt, final, reason = 0, None, ""
    # Context is being read until the orchestrator starts.
    if started:
        # In progress.
        state["context"] = "running"
    # Walk the trace.
    for e in events:
        # Event name.
        name = e.get("event")
        # Track the attempt.
        attempt = e.get("attempt") or attempt
        # The orchestrator has the context.
        if name == "start":
            # Context done.
            state["context"] = "done"
        # A stage began.
        elif name == "begin":
            # Which one.
            stage = e["stage"]
            # A retry resets the stages after the fix.
            if stage == "fix":
                # Clear later stages.
                for key in ("validate", "review", "create_pr"):
                    # Back to waiting.
                    state[key], detail[key] = "waiting", ""
            # In progress.
            state[stage] = "running"
        # The pipeline finished.
        elif name == "finish":
            # Remember the outcome.
            final = e.get("final_status")
            reason = e.get("reason") or reason
            if e.get("crashed"):
                stage = next((k for k, v in state.items() if v == "running"), None) or \
                    ("context" if state["triage"] == "waiting" else None)
                if stage:
                    state[stage], detail[stage] = "failed", e.get("reason", "")
        # A stage errored.
        elif name and name.endswith("_error"):
            # Map to its step.
            stage = {"pr_error": "create_pr"}.get(name, name.removesuffix("_error"))
            # Mark failed.
            state[stage], detail[stage] = "failed", e.get("error", "")
        # A stage finished.
        elif name in _DONE_EVENT.values():
            # Find the step.
            stage = next(k for k, v in _DONE_EVENT.items() if v == name)
            # Outcome of the stage.
            outcome = e.get("verdict") or e.get("status") or e.get("overall") or e.get("decision") or ""
            # These outcomes stop or retry the pipeline.
            bad = outcome in ("CANNOT_FIX", "FAILED", "ERROR", "REJECTED", "REQUIRES_HUMAN_REVIEW",
                              "NEEDS_HUMAN_REVIEW")
            # Record it.
            state[stage], detail[stage] = ("failed" if bad else "done"), outcome
    # Whatever did not run after the end was skipped.
    if final:
        # Close open steps.
        state = {k: ("skipped" if v == "waiting" else "done" if v == "running" else v) for k, v in state.items()}
        if reason:
            for key, value in state.items():
                if value == "failed":
                    detail[key] = reason
    # Return steps with their labels.
    return {"attempt": attempt, "final_status": final,
            "steps": [{"title": t, "note": n, "state": state[k], "detail": detail[k]} for k, t, n in STEPS]}


# Build the dashboard app for these settings.
def create_app(settings: Settings) -> FastAPI:
    # API docs are not needed for a local dashboard.
    app = FastAPI(title="SecureFix AI", docs_url=None, redoc_url=None, openapi_url=None)
    # Guards the in-memory run table.
    lock = threading.Lock()
    # Runs started by this server: id -> live state.
    runs: dict[str, dict] = {}
    # In-memory read source for pages not yet moved to the repository resolver.
    # Remediation still uses settings.target_repo and settings.target_ref.
    connected = {"repo": "", "ref": "", "read_only": True}
    confirmations: dict[str, dict] = {}

    # Cross-site protection and security headers.
    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Writes must come from this page.
        if request.method not in ("GET", "HEAD"):
            # Browser-sent origin.
            origin = request.headers.get("origin")
            # A custom header forces a CORS preflight, which this server never allows.
            if request.headers.get("x-securefix") != "1" or (origin and origin != f"http://{request.headers['host']}"):
                # Refuse.
                return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        # Handle the request.
        response = await call_next(request)
        # No framing and no MIME sniffing.
        response.headers["X-Frame-Options"] = "DENY"
        # Stop browsers guessing content types.
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Return it.
        return response

    # Outermost check: only localhost hosts.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    # Error text with any secret removed.
    def mask_secret(text: str, extra: str = "") -> str:
        text = cli.mask(settings, text)
        if extra:
            text = text.replace(extra, "***")
        return text

    def safe(exc: Exception, extra: str = "") -> str:
        return mask_secret(str(exc) or type(exc).__name__, extra)

    # Copy of JSON data with secrets hidden in every string.
    def clean(value):
        if isinstance(value, str):
            return cli.mask(settings, value)
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        return value

    # Folder of a run, after checking the id.
    def run_dir(run_id: str) -> Path:
        # Reject anything that is not a plain id.
        if not _RUN_ID.match(run_id):
            # Not found.
            raise HTTPException(404, "run not found")
        # Folder path.
        return settings.runs_dir / run_id

    # Saved runs, newest first.
    def saved_runs() -> list[dict]:
        # Collected runs.
        out = []
        # Each summary file.
        for path in settings.runs_dir.glob("*/summary.json"):
            # Skip unreadable files.
            try:
                # Summary lines.
                summary = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(summary, list) or not all(
                        isinstance(s, dict) and {"alert", "final_status"} <= s.keys() for s in summary):
                    raise ValueError("malformed summary")
                # Repository, read from the first record.
                first = path.parent / f"alert-{summary[0]['alert']}.json" if summary else None
                # Empty when unknown.
                repo = json.loads(first.read_text(encoding="utf-8"))["repo"] if first and first.exists() else ""
                # Add it.
                out.append({"run_id": path.parent.name, "repo": repo, "saved_at": path.stat().st_mtime,
                            "alerts": clean(summary)})
            # Being written or broken.
            except (OSError, ValueError, KeyError, TypeError):
                # Ignore.
                continue
        # Newest first.
        return sorted(out, key=lambda r: r["saved_at"], reverse=True)

    def authorized() -> tuple[str, str]:
        try:
            selected = open_repository_store().selected_repository()
        except HTTPException:
            return "", ""
        if not selected:
            return "", ""
        return selected.get("repo") or "", selected.get("branch") or ""

    def connected_source() -> tuple[str, str]:
        store = open_repository_store()
        row = store.selected_repository()
        if not row:
            raise HTTPException(400, "Connect a repository before retrieving existing alerts.")
        if not known_branch(row.get("branch")):
            raise HTTPException(400, "Connect a repository with a saved branch before retrieving existing alerts.")
        return row["repo"], normalize_ref(row["branch"])

    def require_authorized_connection() -> tuple[str, str]:
        repo, ref = authorized()
        if not repo or not ref:
            raise HTTPException(400, "Connect a repository with a saved checking branch before remediation.")
        store = open_repository_store()
        selected = store.selected_repository()
        saved = selected.get("branch") if selected else None
        fixing = selected.get("fixing_branch") if selected else None
        if (not selected or selected.get("repo") != repo or not known_branch(saved)
                or not same_branch(saved, ref) or not known_branch(fixing)):
            saved_label = saved if known_branch(saved) else "unavailable"
            fixing_label = fixing if known_branch(fixing) else "unavailable"
            raise HTTPException(
                403,
                "Remediation is authorized only for the connected repository and checking branch. "
                f"Connected checking branch: {saved_label}. Connected Fixing Branch: {fixing_label}.")
        return selected["repo"], normalize_ref(saved)

    def repository_unavailable() -> HTTPException:
        return HTTPException(503, "Repository management is unavailable because MySQL cannot be reached.")

    schema_ready = False

    def open_repository_store() -> HistoryStore:
        nonlocal schema_ready
        store = HistoryStore(settings)
        if not store.available():
            raise repository_unavailable()
        # shortcut: real MySQL schema is checked once per process; restart after a manual schema change.
        if schema_ready and store._connect is None:
            return store
        try:
            store.initialize()
        except Exception as exc:
            raise repository_unavailable() from exc
        if store._connect is None:
            schema_ready = True
        return store

    def same_branch(left: str | None, right: str | None) -> bool:
        if not isinstance(left, str) or not isinstance(right, str):
            return False
        if not left.strip() or not right.strip():
            return False
        try:
            return normalize_ref(left) == normalize_ref(right)
        except GitHubUrlError:
            return False

    def known_branch(value) -> bool:
        if not isinstance(value, str) or not value.strip():
            return False
        try:
            normalize_ref(value)
            return True
        except GitHubUrlError:
            return False

    def repository_authorized(repo: str, branch: str | None, selected: dict | None = None) -> bool:
        if selected is None:
            target_repo, target_ref = authorized()
        else:
            target_repo, target_ref = selected.get("repo") or "", selected.get("branch") or ""
        return bool(
            repo and branch and target_repo and target_ref
            and repo == target_repo and same_branch(branch, target_ref)
        )

    def public_repository(row: dict, selected: dict | None = None) -> dict:
        branch = row.get("branch") or None
        fixing_branch = row.get("fixing_branch") or None
        allowed = (
            repository_authorized(row["repo"], branch, selected)
            and known_branch(fixing_branch)
            and not same_branch(branch, fixing_branch)
        )
        return {
            "id": row["id"],
            "repo": row["repo"],
            "url": row["url"],
            "visibility": row.get("visibility"),
            "branch": branch,
            "fixing_branch": fixing_branch,
            "github_api_url": row.get("github_api_url") or "https://api.github.com",
            "github_token_set": bool(row.get("github_token")),
            "default_branch": row.get("default_branch"),
            "validation_status": row.get("validation_status") or "unavailable",
            "validated_at": str(row["validated_at"]) if row.get("validated_at") else None,
            "authorized": allowed,
            "read_only": not allowed,
        }

    def selected_repository() -> dict | None:
        store = open_repository_store()
        return store.selected_repository()

    def github_failure(exc: GitHubError, extra: str = "") -> HTTPException:
        text = safe(exc, extra)
        status = getattr(exc, "status", None)
        lowered = text.lower()
        if status is None:
            if "not set" in lowered or "invalid or expired" in lowered:
                return HTTPException(401, "GitHub credentials are missing or invalid.")
            return HTTPException(502, "GitHub is unavailable.")
        if status == 401:
            return HTTPException(401, "GitHub credentials are invalid or expired.")
        if status == 404:
            return HTTPException(404, "Repository not found or inaccessible.")
        if status == 429 or (status == 403 and "rate limit" in lowered):
            return HTTPException(429, "GitHub rate limit reached. Try again later.")
        if status == 403:
            return HTTPException(403, "GitHub denied access to this repository.")
        return HTTPException(502, "GitHub is unavailable.")

    def repo_input(url: str | None, target_repo: str | None) -> str:
        value = (target_repo or url or "").strip()
        if not value:
            raise HTTPException(400, "Enter TARGET_REPO as owner/repo or an HTTPS GitHub URL.")
        return value

    def branch_input(branch: str | None, target_ref: str | None) -> str:
        value = (target_ref or branch or "").strip()
        if not value:
            raise HTTPException(400, "Select a Checking branch.")
        return value

    def normalize_api_url(value: str | None) -> str:
        raw = (value or settings.github_api_url or "https://api.github.com").strip().rstrip("/")
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        allowed = {"api.github.com"}
        configured = urlsplit(settings.github_api_url or "").hostname
        if configured:
            allowed.add(configured.lower())
        if (parts.scheme != "https" or parts.username or parts.password or parts.query or parts.fragment
                or parts.port not in (None, 443) or host not in allowed):
            raise HTTPException(400, "GITHUB_API_URL must be an HTTPS GitHub API URL.")
        return raw

    def saved_repository_for(url: str) -> dict | None:
        try:
            repo = parse_github_repo_url(url)
        except GitHubUrlError:
            return None
        try:
            return open_repository_store().get_repository_by_repo(repo)
        except HTTPException:
            return None

    def github_client(github_token: str | None = None, github_api_url: str | None = None, row: dict | None = None):
        token = (github_token or "").strip() or str((row or {}).get("github_token") or "")
        api_url = normalize_api_url(github_api_url or (row or {}).get("github_api_url") or "https://api.github.com")
        if not token:
            return cli._github(settings), token
        return GitHubClient(token, api_url), token

    def discover_branches(url: str, github_token: str | None = None, github_api_url: str | None = None) -> dict:
        try:
            repo = parse_github_repo_url(url)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        secret = ""
        try:
            client, secret = github_client(github_token, github_api_url, saved_repository_for(url))
            info = client.get_repository(repo)
            branches = client.list_branches(repo)
        except GitHubError as exc:
            raise github_failure(exc, secret) from exc
        if not branches:
            raise HTTPException(400, "No branches are available for this repository.")
        visibility = info.get("visibility") or ("private" if info.get("private") else "public")
        return {
            "repo": repo,
            "visibility": visibility,
            "private": bool(info.get("private")),
            "default_branch": info.get("default_branch"),
            "permissions": info.get("permissions") or {},
            "branches": branches,
            "branch_count": len(branches),
        }

    def validate_github(url: str, branch: str, github_token: str | None = None,
                        github_api_url: str | None = None) -> tuple[str, str, dict]:
        try:
            repo = parse_github_repo_url(url)
            ref = normalize_ref(branch)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        discovered = discover_branches(f"https://github.com/{repo}", github_token, github_api_url)
        if ref.removeprefix("refs/heads/") not in discovered["branches"]:
            raise HTTPException(400, "That branch was not found.")
        return repo, ref, discovered

    def validate_fixing_branch(url: str, branch: str, fixing_branch: str | None,
                               github_token: str | None = None, github_api_url: str | None = None) -> str:
        if fixing_branch is None or not str(fixing_branch).strip():
            raise HTTPException(400, "Select a Fixing Branch.")
        _repo, checking, _info = validate_github(url, branch, github_token, github_api_url)
        _repo, fixing, _info = validate_github(url, fixing_branch, github_token, github_api_url)
        if same_branch(checking, fixing):
            raise HTTPException(400, "The Fixing Branch must be different from the checking branch.")
        return fixing

    def remember_connection(row: dict) -> None:
        branch = row.get("branch") or ""
        connected.update(repo=row["repo"], ref=branch, read_only=not repository_authorized(row["repo"], branch))

    def refuse_if_running() -> None:
        if active():
            raise HTTPException(409, "A remediation run is active.")

    # Open alerts of the connected repository. Viewing pages do not use this.
    def open_alerts() -> tuple:
        repo, ref = connected_source()
        try:
            client = cli._github(settings)
            return client, client.list_alerts(repo, ref=ref or None)
        except GitHubError as exc:
            raise HTTPException(502, safe(exc)) from exc

    def refs_match(alert: dict, ref: str) -> bool:
        instance_ref = ((alert.get("most_recent_instance") or {}).get("ref") or "")
        if not ref:
            return True
        return instance_ref in {ref, ref.removeprefix("refs/heads/"), f"refs/heads/{ref.removeprefix('refs/heads/')}"}

    # The dashboard page.
    @app.get("/", response_class=HTMLResponse)
    def index():
        # Single HTML file.
        return resources.files("securefix").joinpath("web/index.html").read_text(encoding="utf-8")

    # Run that is still going, if any.
    def active() -> str | None:
        # First running entry.
        return next((r for r, s in runs.items() if s["state"] == "running"), None)

    # Dashboard configuration (no secrets).
    @app.get("/api/config")
    def config():
        # Repository, attempt limit and any active run.
        store = HistoryStore(settings)
        connected_repo, connected_ref, connected_fixing_ref = "", "", ""
        selected = None
        database = "available" if store.available() else "unavailable"
        management = "unavailable"
        if database == "available":
            try:
                open_repository_store()
                selected = store.selected_repository()
                management = "available"
            except Exception:
                selected = None
            if selected:
                connected_repo = selected.get("repo") or ""
                connected_ref = selected.get("branch") or ""
                connected_fixing_ref = selected.get("fixing_branch") or ""
        return {"repo": connected_repo, "ref": connected_ref,
                "github_api_url": (selected.get("github_api_url") if selected else None) or "https://api.github.com",
                "max_attempts": settings.max_attempts,
                "active_run": active(), "connected_repo": connected_repo,
                "connected_ref": connected_ref,
                "connected_fixing_ref": connected_fixing_ref,
                "database": database,
                "repository_management": management}

    # Saved alerts for the viewed repository and branch.
    @app.get("/api/alerts")
    def alerts(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        session = latest_viewed_session(view, verified_only=True)
        if not session:
            raise HTTPException(404, "Not retrieved for this repository and branch.")
        latest: dict[int, dict] = {}
        for run in viewed_runs(view):
            for line in run["alerts"]:
                latest.setdefault(line["alert"], {"status": line["final_status"], "run_id": run["run_id"]})
        live = runs.get(active() or "", {})
        active_id = active()
        live_matches = bool(active_id and run_matches_view(active_id, view))
        rows = []
        for finding in session_findings(session):
            number = finding.get("alert_number")
            if not isinstance(number, int):
                continue
            known = latest.get(number, {"status": "NOT_STARTED", "run_id": None})
            if live_matches and number in live.get("alerts", []) and number not in live.get("finished", []):
                known = {"status": "RUNNING", "run_id": active_id}
            rows.append({
                "number": number,
                "rule_id": finding.get("rule_id") or "",
                "rule_description": finding.get("rule_id") or "Saved finding",
                "security_severity_level": finding.get("severity"),
                "cwe": [],
                "location": {"path": finding.get("path") or "", "start_line": finding.get("line") or 0},
                "instance_ref": finding.get("instance_ref") or "",
                "requested_ref": session.get("requested_ref"),
                "ref_matches_request": finding.get("ref_matches_request"),
                **known,
            })
        return rows

    @app.post("/api/runs/confirm")
    def confirm(body: ConfirmRequest):
        repo, ref = require_authorized_connection()
        try:
            want_ref = normalize_ref(body.ref)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.repo != repo or want_ref != ref:
            raise HTTPException(403, "Remediation is authorized only for the configured repository and branch.")
        try:
            client = cli._github(settings)
            items = client.list_alerts(repo, ref=want_ref)
        except GitHubError as exc:
            raise HTTPException(502, safe(exc)) from exc
        chosen = [a for a in items if a["number"] in set(body.alerts)]
        if len(chosen) != len(set(body.alerts)) or not all(refs_match(a, want_ref) for a in chosen):
            raise HTTPException(400, "Some selected alerts are not open on the authorized branch.")
        confirmation_id = str(uuid.uuid4())
        confirmations[confirmation_id] = {"repo": repo, "ref": want_ref, "alerts": sorted(set(body.alerts))}
        return {"confirmation_id": confirmation_id, "repo": repo, "ref": want_ref, "alerts": sorted(set(body.alerts))}

    # Start a run in the background.
    @app.post("/api/runs", status_code=202)
    def start(body: RunRequest):
        repo, ref = require_authorized_connection()
        try:
            want_ref = normalize_ref(body.ref)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.repo != repo or want_ref != ref:
            raise HTTPException(403, "Remediation is authorized only for the configured repository and branch.")
        saved = confirmations.get(body.confirmation_id)
        matched = saved and saved["repo"] == repo and saved["ref"] == want_ref
        matched = matched and saved["alerts"] == sorted(set(body.alerts))
        if not matched:
            raise HTTPException(403, "Remediation confirmation is missing or does not match this request.")
        confirmations.pop(body.confirmation_id, None)
        # One start at a time.
        with lock:
            # Another run is going.
            if active():
                # Refuse.
                raise HTTPException(409, "A run is already in progress.")
            try:
                client = cli._github(settings)
                items = client.list_alerts(repo, ref=want_ref)
            except GitHubError as exc:
                raise HTTPException(502, safe(exc)) from exc
            wanted = set(body.alerts)
            chosen = [a for a in items if a["number"] in wanted and refs_match(a, want_ref)]
            if len(chosen) != len(wanted):
                raise HTTPException(400, "Some selected alerts are no longer open. Refresh the list.")
            # Build the pipeline (fails early on missing keys).
            try:
                # Orchestrator.
                orchestrator = cli.build_orchestrator(settings, client)
                selected = open_repository_store().selected_repository() or {}
                fixing = selected.get("fixing_branch") or ""
                if getattr(orchestrator, "validator", None) is not None and known_branch(fixing):
                    orchestrator.validator.branch = normalize_ref(fixing).removeprefix("refs/heads/")
            # Missing configuration.
            except (GitHubError, LLMError) as exc:
                # Tell the user.
                raise HTTPException(400, safe(exc)) from exc
            # New run state.
            run_id = str(uuid.uuid4())
            # Live state.
            live = {"state": "running", "alerts": [a["number"] for a in chosen], "current": None,
                    "finished": [], "error": None, "repo": repo, "ref": want_ref}
            # Register it.
            runs[run_id] = live

        # Background work.
        def work():
            # Any failure is reported to the page.
            try:
                # Same loop as the CLI.
                cli.run_alerts(settings, client, orchestrator, repo, chosen, run_id,
                               on_start=lambda n: live.update(current=n),
                               on_record=lambda line: live["finished"].append(line["alert"]),
                               ref=want_ref)
                # All done.
                live["state"] = "done"
            # Report unexpected errors instead of losing them.
            except Exception as exc:
                # Mark failed.
                live.update(state="error", error=safe(exc))

        # Start it.
        threading.Thread(target=work, daemon=True).start()
        # Id for polling.
        return {"run_id": run_id}

    # Saved runs.
    @app.get("/api/runs")
    def list_runs(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        return viewed_runs(view)

    # Progress of one run.
    @app.get("/api/runs/{run_id}")
    def run_status(run_id: str, repository_id: int | None = Query(default=None)):
        require_run_view(run_id, repository_id)
        # Folder.
        folder = run_dir(run_id)
        # Live state, if this server started it.
        live = runs.get(run_id)
        # Summary file.
        summary = folder / "summary.json"
        # Unknown run.
        if live is None and not summary.exists():
            # Not found.
            raise HTTPException(404, "run not found")
        # Alerts in the run.
        try:
            numbers = live["alerts"] if live else [s["alert"] for s in json.loads(summary.read_text(encoding="utf-8"))]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise HTTPException(404, "run not found") from exc
        # Per-alert progress.
        rows = []
        # Each alert.
        for number in numbers:
            # Trace file.
            trace = folder / f"alert-{number}.trace.jsonl"
            # Events so far (a half-written last line is ignored).
            events = []
            # Read if present.
            for line in trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []:
                # Parse.
                try:
                    # Keep the event.
                    event = json.loads(line)
                    if isinstance(event, dict):
                        events.append(clean(event))
                # Partial line.
                except ValueError:
                    # Skip it.
                    continue
            # Whether this alert has begun.
            started = bool(events) or bool(live and live["current"] == number)
            # Progress.
            row = progress(events, started)
            # A crashed run stops whatever was in progress.
            if live and live["state"] == "error" and not row["final_status"]:
                # Close steps.
                for step in row["steps"]:
                    # Mark it.
                    step["state"] = {"running": "failed", "waiting": "skipped"}.get(step["state"], step["state"])
            # Add it.
            rows.append({"alert": number, "started": started, **row})
        # Whole run.
        return {"run_id": run_id, "state": live["state"] if live else "done",
                "error": live["error"] if live else None, "alerts": rows}

    # One alert's full record.
    @app.get("/api/runs/{run_id}/alerts/{number}")
    def record(run_id: str, number: int, repository_id: int | None = Query(default=None)):
        require_run_view(run_id, repository_id)
        # Folder.
        folder = run_dir(run_id)
        # Record file.
        path = folder / f"alert-{number}.json"
        # Missing.
        if not path.exists():
            # Not found.
            raise HTTPException(404, "result not found")
        # Load it.
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data.get("attempts"), list):
                raise ValueError("no attempts")
        except (OSError, ValueError, AttributeError) as exc:
            raise HTTPException(404, "result not found") from exc
        # Rule id from the start event.
        trace = folder / f"alert-{number}.trace.jsonl"
        # First line, if any.
        first = trace.read_text(encoding="utf-8").splitlines()[:1] if trace.exists() else []
        # Attach it.
        try:
            data["rule_id"] = json.loads(first[0]).get("rule_id", "") if first else ""
        except (ValueError, AttributeError):
            data["rule_id"] = ""
        # Return the record with a derived read-only outcome. Stored statuses stay unchanged.
        data["outcome"] = derive_record_outcome(data)
        return clean(data)

    @app.get("/api/sources")
    def sources():
        store = open_repository_store()
        selected = store.selected_repository()
        public = public_repository(selected) if selected else None
        return clean({
            "sources": [
                {"id": "github", "label": "GitHub repository", "available": True},
                {"id": "local", "label": "Local project folder", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
                {"id": "provider", "label": "Other Git provider", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
                {"id": "archive", "label": "Source archive URL", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
            ],
            "connected_repo": "" if not public else public["repo"],
            "connected_ref": "" if not public or not public["branch"] else public["branch"],
            "connected_fixing_ref": "" if not public or not public["fixing_branch"] else public["fixing_branch"],
            "selected_repository_id": None if not public else public["id"],
            "selected": public,
            "remediation_repo": "" if not public else public["repo"],
            "remediation_ref": "" if not public or not public["branch"] else public["branch"],
            "repository_management": "available",
        })

    def require_saved_checking_branch(row: dict) -> str:
        if not known_branch(row.get("branch")):
            raise HTTPException(400, "Save a checking branch before connecting this repository.")
        return row["branch"]

    def require_saved_fixing_branch(row: dict) -> str:
        if not known_branch(row.get("fixing_branch")):
            raise HTTPException(400, "Save a Fixing Branch before connecting this repository.")
        return row["fixing_branch"]

    def require_matching_fixing_branch(row: dict, requested: str | None) -> str:
        saved = require_saved_checking_branch(row)
        require_saved_fixing_branch(row)
        if requested is None or not str(requested).strip():
            return saved
        try:
            want = normalize_ref(requested)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not same_branch(saved, want):
            raise HTTPException(400, "Connect uses the saved checking branch. Edit the repository to change it.")
        return saved

    @app.post("/api/sources/github")
    def connect_github(body: ConnectRequest):
        store = open_repository_store()
        repo_value = repo_input(body.url, body.target_repo)
        try:
            repo_name = parse_github_repo_url(repo_value)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        existing = store.get_repository_by_repo(repo_name)
        if existing:
            saved = require_matching_fixing_branch(existing, body.branch or body.target_ref)
            repo, ref, info = validate_github(
                existing["url"] or repo_value, saved, body.github_token, body.github_api_url)
            validate_github(
                existing["url"] or repo_value, require_saved_fixing_branch(existing),
                body.github_token, body.github_api_url)
        else:
            branch_value = branch_input(body.branch, body.target_ref)
            repo, ref, info = validate_github(repo_value, branch_value, body.github_token, body.github_api_url)
            validate_fixing_branch(
                repo_value, branch_value, body.fixing_branch, body.github_token, body.github_api_url)
        visibility = info.get("visibility") or ("private" if info.get("private") else "public")
        with lock:
            refuse_if_running()
            try:
                row = store.connect_repository(
                    repo, f"https://github.com/{repo}", visibility, ref, info.get("default_branch"),
                    datetime.now(UTC).replace(tzinfo=None),
                    None if existing else normalize_ref(body.fixing_branch))
            except Exception as exc:
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be saved.") from exc
            remember_connection(row)
        public = public_repository(row)
        return clean({
            "id": public["id"],
            "repo": repo,
            "ref": ref,
            "visibility": visibility,
            "private": bool(info.get("private")),
            "default_branch": info.get("default_branch"),
            "permissions": info.get("permissions") or {},
            "read_only": public["read_only"],
            "authorized": public["authorized"],
            "persistence": "complete",
        })

    def repository_or_404(store: HistoryStore, repository_id: int) -> dict:
        row = store.get_repository(repository_id)
        if not row:
            raise HTTPException(404, "Repository not found.")
        return row

    def saved_retrieval(repo: str, branch: str | None) -> dict | None:
        if not branch:
            return None
        root = Path(settings.retrievals_dir)
        if not root.exists():
            return None
        matches = []
        for path in root.glob("*/session.json"):
            try:
                session = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if session.get("repo") == repo and same_branch(session.get("requested_ref"), branch):
                matches.append(session)
        if not matches:
            return None
        latest = sorted(matches, key=lambda item: item.get("created_at", ""), reverse=True)[0]
        return {
            "session_id": latest.get("session_id"),
            "status": latest.get("status"),
            "alert_count": latest.get("alert_count"),
            "requested_ref": latest.get("requested_ref"),
        }

    def remove_local_repository_records(repo: str) -> list[str]:
        failures = []
        retrieval_root = Path(settings.retrievals_dir)
        if retrieval_root.exists():
            for path in retrieval_root.glob("*/session.json"):
                try:
                    session = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if session.get("repo") != repo:
                    continue
                try:
                    shutil.rmtree(path.parent)
                except OSError as exc:
                    failures.append(f"{path.parent}: {exc}")
            investigations = retrieval_root / "investigations"
            if investigations.exists():
                for path in investigations.glob("context-*.json"):
                    try:
                        context = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if context.get("repo") != repo:
                        continue
                    try:
                        path.unlink()
                    except OSError as exc:
                        failures.append(f"{path}: {exc}")
        runs_root = Path(settings.runs_dir)
        if runs_root.exists():
            for summary in runs_root.glob("*/summary.json"):
                folder = summary.parent
                record_repo = ""
                try:
                    lines = json.loads(summary.read_text(encoding="utf-8"))
                    first = folder / f"alert-{lines[0]['alert']}.json" if lines else None
                    if first and first.exists():
                        record_repo = json.loads(first.read_text(encoding="utf-8")).get("repo") or ""
                except (OSError, ValueError, KeyError, TypeError, IndexError):
                    continue
                if record_repo != repo:
                    continue
                try:
                    shutil.rmtree(folder)
                except OSError as exc:
                    failures.append(f"{folder}: {exc}")
        return failures

    @app.get("/api/repositories")
    def list_repositories():
        store = open_repository_store()
        selected = store.selected_repository()
        return clean({
            "repositories": [public_repository(row, selected) for row in store.list_repositories()],
            "selected_repository_id": None if not selected else selected["id"],
        })

    @app.post("/api/repositories/branches")
    def discover_repository_branches(body: BranchDiscoveryRequest):
        return clean(discover_branches(
            repo_input(body.url, body.target_repo), body.github_token, body.github_api_url))

    @app.post("/api/repositories")
    def add_repository(body: ConnectRequest):
        repo_value = repo_input(body.url, body.target_repo)
        branch_value = branch_input(body.branch, body.target_ref)
        repo, ref, info = validate_github(repo_value, branch_value, body.github_token, body.github_api_url)
        fixing = validate_fixing_branch(
            repo_value, branch_value, body.fixing_branch, body.github_token, body.github_api_url)
        store = open_repository_store()
        visibility = info.get("visibility") or ("private" if info.get("private") else "public")
        with lock:
            refuse_if_running()
            if store.get_repository_by_repo(repo):
                raise HTTPException(409, "That repository is already saved.")
            try:
                row = store.save_repository(
                    repo, f"https://github.com/{repo}", visibility, ref, info.get("default_branch"),
                    datetime.now(UTC).replace(tzinfo=None), fixing,
                    (body.github_token or "").strip() or None,
                    (body.github_api_url or "").strip() or "https://api.github.com")
            except ValueError as exc:
                raise HTTPException(409, "That repository is already saved.") from exc
            except Exception as exc:
                if "Duplicate" in str(exc) or "duplicate" in str(exc).lower():
                    raise HTTPException(409, "That repository is already saved.") from exc
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be saved.") from exc
        return clean(public_repository(row))

    @app.get("/api/repositories/{repository_id}")
    def repository_detail(repository_id: int):
        store = open_repository_store()
        row = repository_or_404(store, repository_id)
        detail = public_repository(row)
        detail["retrieval"] = saved_retrieval(row["repo"], row.get("branch"))
        if detail["retrieval"] is None:
            detail["retrieval_status"] = "unavailable"
        return clean(detail)

    @app.get("/api/repositories/{repository_id}/branches")
    def saved_repository_branches(repository_id: int):
        store = open_repository_store()
        row = repository_or_404(store, repository_id)
        discovered = discover_branches(row["url"] or f"https://github.com/{row['repo']}")
        discovered["id"] = row["id"]
        discovered["saved_branch"] = row.get("branch")
        discovered["saved_fixing_branch"] = row.get("fixing_branch")
        return clean(discovered)

    @app.put("/api/repositories/{repository_id}")
    def update_repository(repository_id: int, body: RepositoryUpdate):
        store = open_repository_store()
        row = repository_or_404(store, repository_id)
        url = body.target_repo or body.url or row["url"]
        try:
            requested = parse_github_repo_url(url)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if requested != row["repo"]:
            raise HTTPException(400, "Changing the repository identity requires delete and add.")
        branch_value = branch_input(body.branch, body.target_ref)
        repo, ref, info = validate_github(
            f"https://github.com/{row['repo']}", branch_value, body.github_token, body.github_api_url)
        requested_fixing = body.fixing_branch if body.fixing_branch is not None else row.get("fixing_branch")
        fixing = validate_fixing_branch(
            f"https://github.com/{row['repo']}", branch_value, requested_fixing, body.github_token, body.github_api_url)
        visibility = info.get("visibility") or ("private" if info.get("private") else "public")
        with lock:
            refuse_if_running()
            try:
                token = (body.github_token or "").strip() or row.get("github_token")
                api_url = (body.github_api_url or "").strip() or row.get("github_api_url") or "https://api.github.com"
                updated = store.update_repository(
                    repository_id, f"https://github.com/{repo}", visibility, ref, info.get("default_branch"),
                    datetime.now(UTC).replace(tzinfo=None), fixing, token, api_url)
            except Exception as exc:
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be saved.") from exc
            selected = store.selected_repository()
            if selected and selected["id"] == repository_id:
                remember_connection(updated)
        return clean(public_repository(updated))

    @app.post("/api/repositories/{repository_id}/select")
    def select_repository(repository_id: int):
        store = open_repository_store()
        row = repository_or_404(store, repository_id)
        saved = require_saved_checking_branch(row)
        fixing = require_saved_fixing_branch(row)
        repo, ref, info = validate_github(row["url"], saved, row.get("github_token"), row.get("github_api_url"))
        validate_github(row["url"], fixing, row.get("github_token"), row.get("github_api_url"))
        visibility = info.get("visibility") or ("private" if info.get("private") else "public")
        with lock:
            refuse_if_running()
            try:
                selected = store.select_repository(
                    repository_id, f"https://github.com/{repo}", visibility, ref, info.get("default_branch"),
                    datetime.now(UTC).replace(tzinfo=None))
            except Exception as exc:
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be selected.") from exc
            remember_connection(selected)
        return clean(public_repository(selected))

    @app.post("/api/repositories/{repository_id}/validate-connect")
    def validate_connect_repository(repository_id: int, body: ValidateConnectRequest):
        store = open_repository_store()
        row = repository_or_404(store, repository_id)
        saved = require_matching_fixing_branch(row, body.branch)
        with lock:
            refuse_if_running()
            repo, ref, info = validate_github(
                row["url"] or f"https://github.com/{row['repo']}", saved, row.get("github_token"), row.get("github_api_url"))
            validate_github(
                row["url"] or f"https://github.com/{row['repo']}", require_saved_fixing_branch(row),
                row.get("github_token"), row.get("github_api_url"))
            visibility = info.get("visibility") or ("private" if info.get("private") else "public")
            try:
                selected = store.select_repository(
                    repository_id, f"https://github.com/{repo}", visibility, ref, info.get("default_branch"),
                    datetime.now(UTC).replace(tzinfo=None))
            except Exception as exc:
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be selected.") from exc
            remember_connection(selected)
        public = public_repository(selected)
        public["connected"] = True
        return clean(public)

    @app.delete("/api/repositories/{repository_id}")
    def delete_repository(repository_id: int):
        store = open_repository_store()
        with lock:
            refuse_if_running()
            try:
                row = store.delete_repository(repository_id)
            except KeyError as exc:
                raise HTTPException(404, "Repository not found.") from exc
            except Exception as exc:
                raise HTTPException(
                    503, "Repository management is unavailable because the repository could not be deleted.") from exc
            if connected.get("repo") == row["repo"]:
                connected.update(repo="", ref="", read_only=True)
        failures = remove_local_repository_records(row["repo"])
        if failures:
            return JSONResponse({
                "deleted": True,
                "cleanup": "incomplete",
                "detail": "The repository was removed from MySQL, but local file cleanup is incomplete.",
                "failures": failures,
            }, status_code=500)
        return {"deleted": True, "cleanup": "complete", "id": repository_id, "repo": row["repo"]}

    def latest_session() -> dict | None:
        root = Path(settings.retrievals_dir)
        if not root.exists():
            return None
        sessions = []
        for path in root.glob("*/session.json"):
            try:
                sessions.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        if not sessions:
            return None
        return sorted(sessions, key=lambda item: item.get("created_at", ""), reverse=True)[0]

    def verified_session(session: dict, store: HistoryStore | None = None) -> dict:
        folder = Path(settings.retrievals_dir) / str(session.get("session_id") or "")
        store = store or HistoryStore(settings)
        usable = store if store.available() else None
        if not folder.exists():
            return {**session, **verify_retrieval(settings, usable, None, session)}
        try:
            return apply_retrieval_verification(settings, usable, folder, session)
        except (OSError, ValueError):
            result = verify_retrieval(settings, usable, folder, session)
            result["persistence"] = "incomplete"
            return {**session, **result}

    def reconcile_view(store: HistoryStore) -> None:
        if store.available():
            reconcile(settings, store)

    def resolve_view(repository_id: int | None) -> dict:
        store = open_repository_store()
        connected_row = store.selected_repository()
        if repository_id is None:
            row = connected_row
            if row is None:
                raise HTTPException(404, "Select a repository.")
        else:
            row = store.get_repository(repository_id)
            if not row:
                raise HTTPException(404, "Repository not found.")
        branch = row.get("branch") if known_branch(row.get("branch")) else None
        return {
            "store": store,
            "row": row,
            "repository_id": row["id"],
            "repository": row["repo"],
            "branch": branch,
            "is_connected": bool(connected_row and connected_row["id"] == row["id"]),
        }

    def view_context(view: dict, availability: str, retrieval_status: str | None = None) -> dict:
        return {
            "repository_id": view["repository_id"],
            "repository": view["repository"],
            "branch": view["branch"],
            "is_connected": view["is_connected"],
            "availability": availability,
            "retrieval_status": retrieval_status,
        }

    def require_view_branch(view: dict) -> str:
        if not view["branch"]:
            raise HTTPException(404, "Branch information unavailable.")
        return view["branch"]

    def session_findings(session: dict) -> list[dict]:
        session_id = session.get("session_id")
        repo = normalize_repo(session.get("repo"))
        findings = session.get("findings")
        if not session_id or not repo or not isinstance(findings, list):
            return []
        kept = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if finding.get("session_id") and finding.get("session_id") != session_id:
                continue
            if normalize_repo(finding.get("repo")) != repo:
                continue
            kept.append(finding)
        return kept

    def session_matches_view(session: dict, view: dict) -> bool:
        if not view["branch"]:
            return False
        if normalize_repo(session.get("repo")) != view["repository"]:
            return False
        if not same_branch(session.get("requested_ref"), view["branch"]):
            return False
        session_id = session.get("session_id")
        store = view["store"]
        try:
            rows = [row for row in store.fetch("list_retrievals") if row.get("session_id") == session_id]
        except Exception:
            rows = []
        if rows:
            row = rows[0]
            if normalize_repo(row.get("repo")) != view["repository"]:
                return False
            if not same_branch(row.get("requested_ref"), session.get("requested_ref")):
                return False
        return True

    def matching_sessions(view: dict) -> list[dict]:
        root = Path(settings.retrievals_dir)
        sessions = []
        if root.exists():
            for path in root.glob("*/session.json"):
                try:
                    session = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(session, dict) and session_matches_view(session, view):
                    sessions.append(session)
        sessions.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        return sessions

    def viewed_sessions(view: dict, verified_only: bool = False) -> list[dict]:
        reconcile_view(view["store"])
        sessions = []
        for session in matching_sessions(view):
            current = verified_session(session, view["store"])
            if verified_only and current.get("persistence") != "complete":
                continue
            sessions.append(current)
        return sessions

    def latest_viewed_session(view: dict, verified_only: bool = True) -> dict | None:
        reconcile_view(view["store"])
        for session in matching_sessions(view):
            current = verified_session(session, view["store"])
            if verified_only and current.get("persistence") != "complete":
                continue
            return current
        return None

    def run_identity(run_id: str, store: HistoryStore | None = None, live: dict | None = None) -> dict | None:
        folder = settings.runs_dir / run_id
        if not folder.exists() and not live:
            return None
        repos: set[str] = set()
        branches: set[str] = set()
        alert_files = list(folder.glob("alert-*.json")) if folder.exists() else []
        if not alert_files and not live:
            return None
        for path in alert_files:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            repo = normalize_repo(data.get("repo") if isinstance(data, dict) else None)
            if not repo:
                return None
            repos.add(repo)
        for path in folder.glob("context-*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if not isinstance(data, dict):
                return None
            repo = normalize_repo(data.get("repo"))
            if data.get("repo") and not repo:
                return None
            if repo:
                repos.add(repo)
            if not known_branch(data.get("base_ref")):
                return None
            branches.add(normalize_ref(data["base_ref"]))
        if store is not None and store.available():
            try:
                rows = [row for row in store.fetch("list_runs") if row.get("run_id") == run_id]
            except Exception:
                rows = []
            if rows:
                row = rows[0]
                repo = normalize_repo(row.get("repo"))
                if not repo or not known_branch(row.get("ref_name")):
                    return None
                repos.add(repo)
                branches.add(normalize_ref(row["ref_name"]))
        if live:
            repo = normalize_repo(live.get("repo"))
            if not repo or not known_branch(live.get("ref")):
                return None
            repos.add(repo)
            branches.add(normalize_ref(live["ref"]))
        if len(repos) != 1 or len(branches) != 1:
            return None
        return {"repo": next(iter(repos)), "branch": next(iter(branches))}

    def run_matches_view(run_id: str, view: dict) -> bool:
        identity = run_identity(run_id, view["store"], runs.get(run_id))
        return bool(
            identity and identity["repo"] == view["repository"] and same_branch(identity["branch"], view["branch"])
        )

    def viewed_runs(view: dict) -> list[dict]:
        if not view["branch"]:
            return []
        out = []
        for run in saved_runs():
            identity = run_identity(run["run_id"], view["store"], runs.get(run["run_id"]))
            if not identity:
                continue
            if identity["repo"] != view["repository"] or not same_branch(identity["branch"], view["branch"]):
                continue
            out.append({**run, "repo": identity["repo"], "branch": identity["branch"]})
        return out

    def require_run_view(run_id: str, repository_id: int | None) -> dict:
        view = resolve_view(repository_id)
        require_view_branch(view)
        if not run_matches_view(run_id, view):
            raise HTTPException(404, "run not found")
        return view

    @app.post("/api/retrievals")
    def retrieve(repository_id: int | None = Query(default=None)):
        repo, ref = connected_source()
        session_id = str(uuid.uuid4())
        folder = Path(settings.retrievals_dir) / session_id
        folder.mkdir(parents=True, exist_ok=True)
        client = None
        alerts = []
        analyses = []
        analysis_error = ""
        try:
            client = cli._github(settings)
            alerts = client.list_alerts(repo, ref=ref or None)
        except GitHubError as exc:
            raise HTTPException(502, safe(exc)) from exc
        try:
            analyses = client.list_analyses(repo, ref=ref or None)
        except GitHubError as exc:
            analysis_error = safe(exc)
        if analysis_error:
            status = "analysis_unavailable"
            label = "Analysis status unavailable"
        elif analyses:
            status = "analysis_detected"
            label = "GitHub CodeQL analysis detected"
        else:
            status = "alerts_retrieved"
            label = "Existing alerts retrieved"
        analysis_id = analyses[0].get("id") if analyses else None
        findings = []
        for item in alerts:
            instance = item.get("most_recent_instance") or {}
            findings.append({
                "repo": repo,
                "alert_number": item["number"],
                "instance_ref": instance.get("ref") or "",
                "requested_ref": ref,
                "ref_matches_request": refs_match(item, ref) if ref else None,
                "analysis_id": analysis_id,
                "session_id": session_id,
                "rule_id": (item.get("rule") or {}).get("id", ""),
                "severity": (item.get("rule") or {}).get("security_severity_level"),
                "path": (instance.get("location") or {}).get("path") or "",
                "line": (instance.get("location") or {}).get("start_line") or 0,
            })
        session = {
            "session_id": session_id,
            "repo": repo,
            "requested_ref": ref,
            "status": status,
            "label": label,
            "securefix_started_scan": False,
            "analysis_id": analysis_id,
            "analysis_count": len(analyses),
            "alert_count": len(alerts),
            "analysis_error": analysis_error,
            "findings": findings,
            "created_at": datetime.now(UTC).isoformat(),
            "note": "SecureFix retrieved existing GitHub CodeQL results. It did not start a scan.",
        }
        try:
            sha = client.get_branch_sha(repo, ref.removeprefix("refs/heads/"))
            paths, truncated = client.list_paths(repo, sha)
            texts = {}
            package = next((path for path in paths
                            if path.replace("\\", "/").endswith("package.json")
                            and "node_modules/" not in path.replace("\\", "/")), None)
            if package:
                try:
                    texts[package] = client.get_file(repo, package, sha)
                except GitHubError:
                    texts = {}
            detected = detect_languages(paths, texts)
            detected["tree_truncated"] = truncated
            session["languages"] = detected
        except (GitHubError, AttributeError):
            session["languages"] = None
        safe_write_json(folder / "session.json", session)
        persistence = "complete"
        store = HistoryStore(settings)
        operation_id = f"retrieval:{session_id}"
        try:
            if not store.available():
                raise DatabaseUnavailable("MySQL is unavailable.")
            store.initialize()
            store.execute("upsert_retrieval",
                          (session_id, operation_id, repo, ref, status, analysis_id, str(folder), 1))
            for finding in findings:
                store.execute("upsert_finding", (
                    session_id, finding["alert_number"], repo, finding["instance_ref"], analysis_id,
                    f"finding:{session_id}:{finding['alert_number']}"))
        except Exception as exc:
            write_failure(folder, operation_id, "retrieval", safe(exc))
            persistence = "incomplete"
        session["persistence"] = persistence
        safe_write_json(folder / "session.json", session)
        if store.available():
            session = apply_retrieval_verification(settings, store, folder, session)
        else:
            session = {**session, **verify_retrieval(settings, store, folder)}
        return clean(session)

    @app.get("/api/retrievals/latest")
    def retrieval_latest(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        session = latest_viewed_session(view, verified_only=False)
        if not session:
            raise HTTPException(404, "No retrieval session yet.")
        return clean({**session, **view_context(view, "available", session.get("status"))})

    @app.get("/api/overview")
    def overview(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        connected_row = view["store"].selected_repository()
        if not view["branch"]:
            return clean({
                **view_context(view, "branch_unavailable"),
                "connected_repo": "" if not connected_row else connected_row.get("repo") or "",
                "connected_ref": "" if not connected_row else connected_row.get("branch") or "",
                "connected_fixing_ref": "" if not connected_row else connected_row.get("fixing_branch") or "",
                "database": "available",
                "retrieval": None,
                "severity": None,
                "saved_runs": None,
                "note": "Counts come from the latest retrieval and saved run files. SecureFix did not start a scan.",
            })
        session = latest_viewed_session(view, verified_only=True)
        findings = session_findings(session) if session else []
        severity = None
        if session:
            severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for finding in findings:
                level = finding.get("severity")
                if level in severity:
                    severity[level] += 1
        runs_saved = viewed_runs(view)
        return clean({
            **view_context(view, "available" if session else "not_retrieved", None if not session else session.get("status")),
            "connected_repo": "" if not connected_row else connected_row.get("repo") or "",
            "connected_ref": "" if not connected_row else connected_row.get("branch") or "",
            "connected_fixing_ref": "" if not connected_row else connected_row.get("fixing_branch") or "",
            "database": "available",
            "retrieval": None if not session else {
                "session_id": session["session_id"],
                "label": session.get("label"),
                "status": session.get("status"),
                "alert_count": session.get("alert_count"),
                "persistence": session.get("persistence", "unknown"),
                "original_failure": session.get("original_failure"),
                "reconciliation": session.get("reconciliation"),
                "verification": session.get("verification"),
                "repo": session.get("repo"),
                "requested_ref": session.get("requested_ref"),
            },
            "severity": severity,
            "saved_runs": len(runs_saved) if session or runs_saved else None,
            "note": "Counts come from the latest retrieval and saved run files. SecureFix did not start a scan.",
        })

    @app.get("/api/history")
    def history(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        store = view["store"]
        reconcile(settings, store)
        try:
            retrievals = store.fetch("list_retrievals")
            run_rows = store.fetch("list_runs")
            failures = store.fetch("list_open_failures")
        except Exception as exc:
            return JSONResponse({"database": "unavailable", "detail": safe(exc)}, status_code=503)
        verified = []
        seen = set()
        for row in retrievals:
            session_id = row.get("session_id")
            folder = Path(settings.retrievals_dir) / str(session_id or "")
            session = row
            if folder.exists():
                try:
                    session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    session = row
            if not session_matches_view(session if isinstance(session, dict) else row, view):
                continue
            seen.add(session_id)
            if folder.exists():
                try:
                    result = apply_retrieval_verification(settings, store, folder, row)
                except (OSError, ValueError):
                    result = verify_retrieval(settings, store, folder, row)
                    result["persistence"] = "incomplete"
            else:
                result = verify_retrieval(settings, store, None, row)
            verified.append({**row, **result})
        root = Path(settings.retrievals_dir)
        if root.exists():
            for path in root.glob("*/session.json"):
                if path.parent.name in seen:
                    continue
                try:
                    session = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not session_matches_view(session, view):
                    continue
                verified.append({**session, **verify_retrieval(settings, store, path.parent)})
        matched_runs = []
        for row in run_rows:
            identity = run_identity(str(row.get("run_id") or ""), store, runs.get(str(row.get("run_id") or "")))
            if identity and identity["repo"] == view["repository"] and same_branch(identity["branch"], view["branch"]):
                matched_runs.append(row)
        attributed_failures = []
        for failure in failures:
            artifact = str(failure.get("artifact_path") or "")
            session_id = Path(artifact).name
            folder = Path(settings.retrievals_dir) / session_id
            run_folder = settings.runs_dir / session_id
            owned = False
            if (folder / "session.json").exists():
                try:
                    session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
                    owned = session_matches_view(session, view)
                except (OSError, ValueError):
                    owned = False
            elif run_folder.exists():
                owned = run_matches_view(session_id, view)
            if owned:
                attributed_failures.append(failure)
        incomplete = [row for row in verified if row.get("persistence") != "complete"]
        incomplete += [row for row in matched_runs if not row.get("persistence_complete")]
        return clean({**view_context(view, "available"), "database": "available", "retrievals": verified,
                      "runs": matched_runs, "open_failures": attributed_failures,
                      "incomplete": bool(incomplete or attributed_failures),
                      "note": "MySQL stores paths to the JSON artifacts under runs/ and retrievals/."})

    def saved_investigation(number: int, view: dict) -> tuple[dict, dict | None] | None:
        for run in viewed_runs(view):
            context_path = settings.runs_dir / run["run_id"] / f"context-{number}.json"
            record_path = settings.runs_dir / run["run_id"] / f"alert-{number}.json"
            if not context_path.exists():
                continue
            try:
                ctx = json.loads(context_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if normalize_repo(ctx.get("repo")) != view["repository"] or not same_branch(ctx.get("base_ref"), view["branch"]):
                continue
            alert = ctx.get("alert") if isinstance(ctx.get("alert"), dict) else {}
            if alert.get("number") not in (None, number):
                continue
            record = None
            if record_path.exists():
                try:
                    record = json.loads(record_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    record = None
                if record and normalize_repo(record.get("repo")) != view["repository"]:
                    continue
            return ctx, record
        session = latest_viewed_session(view, verified_only=False)
        owned = bool(session and any(finding.get("alert_number") == number for finding in session_findings(session)))
        candidates = []
        if session and session.get("session_id"):
            candidates.append(Path(settings.retrievals_dir) / str(session["session_id"]) / f"context-{number}.json")
        candidates.append(Path(settings.retrievals_dir) / "investigations" / f"context-{number}.json")
        for path in candidates:
            if not path.exists():
                continue
            try:
                ctx = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if normalize_repo(ctx.get("repo")) != view["repository"] or not same_branch(ctx.get("base_ref"), view["branch"]):
                continue
            alert = ctx.get("alert") if isinstance(ctx.get("alert"), dict) else {}
            if alert.get("number") not in (None, number):
                continue
            if not owned:
                return None
            return ctx, None
        return None

    def load_issue_context(number: int, view: dict) -> dict | None:
        session = latest_viewed_session(view, verified_only=True)
        if not session or not any(finding.get("alert_number") == number for finding in session_findings(session)):
            return None
        client, _secret = github_client(row=view["row"])
        try:
            alert = client.get_alert(view["repository"], number)
            if not refs_match(alert, view["branch"]):
                raise HTTPException(404, "Investigation not found for this repository and branch.")
            ctx = ContextBuilder(
                client, getattr(settings, "context_window", 15), getattr(settings, "context_max_lines", 200),
            ).build(view["repository"], alert, str(session.get("session_id") or "investigation"))
        except HTTPException:
            raise
        except GitHubError as exc:
            raise github_failure(exc) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(502, "SecureFix couldn't load the code for this alert.") from exc
        payload = ctx.model_dump()
        safe_write_json(Path(settings.retrievals_dir) / str(session["session_id"]) / f"context-{number}.json", payload)
        return payload

    @app.get("/api/alerts/{number}/investigation")
    def investigation(number: int, repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        found = saved_investigation(number, view)
        source = "saved"
        if not found:
            loaded = load_issue_context(number, view)
            if not loaded:
                raise HTTPException(404, "Investigation not found for this repository and branch.")
            found = (loaded, None)
            source = "github"
        ctx, record = found
        flow = ctx.get("data_flow") or []
        return clean({
            **view_context(view, "available"),
            "alert": ctx.get("alert"),
            "repo": ctx.get("repo"),
            "ref": ctx.get("base_ref"),
            "data_flow": flow,
            "code_context": ctx.get("code_context") or [],
            "context_truncated": ctx.get("context_truncated"),
            "triage": None if not record else record.get("triage"),
            "review": None if not record or not record.get("attempts") else record["attempts"][-1].get("review"),
            "context_source": source,
            "attack_path": "unavailable" if not flow else "saved_sarif",
            "note": "This shows the current finding and code. It does not start a fix.",
        })

    @app.get("/api/languages")
    def languages(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        session = latest_viewed_session(view, verified_only=True)
        snapshot = None if not session else session.get("languages")
        if not isinstance(snapshot, dict) or not snapshot.get("languages"):
            raise HTTPException(404, "Language data unavailable.")
        detected = dict(snapshot)
        detected["adapters"] = [adapter_status(name) for name in detected.get("languages") or {}]
        detected["isolation"] = isolation_status()
        detected["codeql_cli"] = codeql_cli_status()
        detected.update(view_context(view, "available", session.get("status")))
        return detected

    @app.get("/api/adapters")
    def adapters():
        return {"adapters": registry(), "isolation": isolation_status(), "codeql_cli": codeql_cli_status()}

    def github_only() -> None:
        raise HTTPException(400, "Only a public GitHub repository URL is supported.")

    @app.post("/api/local/sessions")
    def local_session(body: dict | None = None):
        github_only()

    @app.get("/api/local/sessions/{session_id}")
    def local_session_get(session_id: str):
        github_only()

    @app.post("/api/local/sessions/{session_id}/execute")
    def local_execute(session_id: str):
        github_only()

    @app.post("/api/local/inspect")
    def local_inspect(body: dict | None = None):
        github_only()

    @app.post("/api/archives/inspect")
    def archive_inspect(body: dict | None = None):
        github_only()

    @app.post("/api/archives/execute")
    def archive_execute():
        github_only()

    @app.get("/api/runs/{run_id}/alerts/{number}/patch")
    def patch(run_id: str, number: int, repository_id: int | None = Query(default=None)):
        require_run_view(run_id, repository_id)
        path = run_dir(run_id) / f"alert-{number}.json"
        if not path.exists():
            raise HTTPException(404, "result not found")
        data = json.loads(path.read_text(encoding="utf-8"))
        attempts = data.get("attempts") or []
        diff = ""
        if attempts:
            diff = ((attempts[-1].get("fix_proposal") or {}).get("unified_diff")) or ""
        if not diff:
            raise HTTPException(404, "no patch saved")
        return {"run_id": run_id, "alert": number, "unified_diff": diff}

    @app.get("/api/pulls")
    def pulls(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        rows = []
        for run in viewed_runs(view):
            for line in run["alerts"]:
                pr = line.get("pr")
                if not pr:
                    continue
                url = pr.get("url") if isinstance(pr, dict) else pr
                number = pr.get("number") if isinstance(pr, dict) else None
                if number is None and isinstance(url, str):
                    found = re.search(r"/pull/(\d+)", url)
                    number = int(found.group(1)) if found else None
                draft = pr.get("draft") if isinstance(pr, dict) else None
                rows.append({
                    "run_id": run["run_id"], "repo": run["repo"], "alert": line["alert"],
                    "url": url, "ai_accepted": line.get("final_status") == "PR_CREATED",
                    "lookup_status": "unavailable", "lookup_error": "", "human_approved": None,
                    "merged": None, "draft": draft if isinstance(draft, bool) else None,
                    "github_state": "unknown",
                    "pull_request": "draft_recorded" if draft is True else "unknown",
                    "reviewer": None, "reviewed_at": None, "review_state": None,
                    "note": "AI accepted, human approved, merge, and GitHub lookup are separate states. SecureFix never merges.",
                })
        return rows

    @app.get("/api/intelligence")
    def intelligence(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        session = latest_viewed_session(view, verified_only=True)
        findings = session_findings(session) if session else []
        finished = [line for run in viewed_runs(view) for line in run["alerts"]]
        accepted = [line for line in finished if line.get("final_status") == "PR_CREATED"]
        return {
            **view_context(view, "available" if session else "not_retrieved", None if not session else session.get("status")),
            "findings": None if not session else len(findings),
            "finding_denominator": "alerts in the latest retrieval session",
            "findings_available": bool(session),
            "runs": len(finished),
            "run_denominator": "saved alert results",
            "accepted": len(accepted),
            "accepted_rate": None if not finished else round(len(accepted) / len(finished), 3),
            "accepted_rate_denominator": "saved alert results",
            "note": "Rates use only saved local records. Missing retrievals are not treated as zero findings.",
        }

    @app.get("/api/compare")
    def compare_sessions(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        sessions = viewed_sessions(view, verified_only=True)
        if len(sessions) < 2:
            raise HTTPException(404, "Two retrieval sessions are required for comparison.")
        def rows(session):
            out = []
            for finding in session_findings(session):
                path = finding.get("path") or ""
                line = int(finding.get("line") or 0)
                out.append({**finding, "path": path, "line": line,
                            "identity": finding_identity(finding.get("repo", ""), finding.get("rule_id", ""),
                                                         path, line)})
            return out
        return compare_findings(rows(sessions[1]), rows(sessions[0]))

    @app.get("/api/audit")
    def audit(repository_id: int | None = Query(default=None)):
        view = resolve_view(repository_id)
        require_view_branch(view)
        store = view["store"]
        mysql_rows = []
        try:
            reconcile(settings, store)
            for row in store.fetch("list_retrievals"):
                folder = Path(settings.retrievals_dir) / str(row.get("session_id") or "")
                session = row
                if (folder / "session.json").exists():
                    try:
                        session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        session = row
                if session_matches_view(session if isinstance(session, dict) else row, view):
                    mysql_rows.append(row)
            for row in store.fetch("list_runs"):
                if run_matches_view(str(row.get("run_id") or ""), view):
                    mysql_rows.append(row)
        except Exception:
            return JSONResponse({"database": "unavailable", "detail": "Audit is unavailable because MySQL cannot be reached."},
                                status_code=503)
        mysql_retrievals = {row.get("session_id") for row in mysql_rows if row.get("session_id")}
        mysql_runs = {row.get("run_id") for row in mysql_rows if row.get("run_id")}
        events = []
        for run in viewed_runs(view):
            events.append({
                "kind": "run", "id": run["run_id"], "repo": run["repo"],
                "when": run.get("saved_at"), "alert_count": len(run.get("alerts") or []),
                "in_database": run["run_id"] in mysql_runs,
                "path": str(settings.runs_dir / run["run_id"]),
            })
        for session in viewed_sessions(view, verified_only=False):
            session_id = session.get("session_id")
            folder = Path(settings.retrievals_dir) / str(session_id or "")
            events.append({
                "kind": "retrieval", "id": session_id, "repo": session.get("repo"),
                "when": session.get("created_at"), "status": session.get("status"),
                "label": session.get("label"), "persistence": session.get("persistence"),
                "alert_count": session.get("alert_count"),
                "in_database": session_id in mysql_retrievals,
                "path": str(folder / "session.json"),
            })
            persistence = folder / "persistence.json"
            if persistence.exists():
                events.append({
                    "kind": "persistence", "id": session_id, "repo": session.get("repo"),
                    "when": session.get("created_at"), "persistence": session.get("persistence"),
                    "in_database": session_id in mysql_retrievals,
                    "path": str(persistence),
                })
        return {**view_context(view, "available"), "database": "available", "events": events, "mysql": mysql_rows,
                "note": "Use Audit to confirm SecureFix saved local records for the viewed repository. It does not start a scan or a fix."}

    @app.post("/api/investigations")
    def batch_investigation(body: dict, repository_id: int | None = Query(default=None)):
        alerts = (body or {}).get("alerts") or []
        if not isinstance(alerts, list) or not alerts or len(alerts) > 20:
            raise HTTPException(400, "Select between 1 and 20 alerts to investigate.")
        results = []
        for number in alerts:
            try:
                results.append(investigation(int(number), repository_id))
            except HTTPException as exc:
                results.append({"alert": number, "error": exc.detail})
        return {"investigations": results, "remediation_started": False}

    # The app.
    return app
