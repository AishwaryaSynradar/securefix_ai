"""Local FastAPI service behind the dashboard. Reuses the CLI's pipeline wiring."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Read records and traces.
import json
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

# Web framework.
from fastapi import FastAPI, HTTPException, Request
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
from securefix.store import DatabaseUnavailable, HistoryStore, reconcile, write_failure

# Shared pipeline wiring.
from securefix import cli
# Settings type.
from securefix.config import Settings
# GitHub error type.
from securefix.github import GitHubError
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
    url: str
    branch: str


# Turn an alert's trace into the state of each step.
def progress(events: list[dict], started: bool) -> dict:
    # Every step starts waiting.
    state = {key: "waiting" for key, _, _ in STEPS}
    # Optional detail per step.
    detail = {key: "" for key, _, _ in STEPS}
    # Current attempt and final status.
    attempt, final = 0, None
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
    # Dashboard read source. Remediation still uses settings.target_repo and settings.target_ref.
    connected = {"repo": settings.target_repo, "ref": settings.target_ref or "", "read_only": False}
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
    def safe(exc: Exception) -> str:
        return cli.mask(settings, str(exc) or type(exc).__name__)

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
        return settings.target_repo, settings.target_ref or ""

    def read_source() -> tuple[str, str]:
        repo = connected.get("repo") or settings.target_repo
        ref = connected.get("ref") or settings.target_ref or ""
        if not repo:
            raise HTTPException(400, "Connect a GitHub repository or set TARGET_REPO.")
        return repo, ref

    # Open alerts of the connected read source.
    def open_alerts() -> tuple:
        repo, ref = read_source()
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
        return {"repo": settings.target_repo, "ref": settings.target_ref, "max_attempts": settings.max_attempts,
                "active_run": active(), "connected_repo": connected.get("repo") or "",
                "connected_ref": connected.get("ref") or "",
                "database": "available" if store.available() else "unavailable"}

    # Open alerts with their latest SecureFix status.
    @app.get("/api/alerts")
    def alerts():
        # Fetch alerts.
        _, items = open_alerts()
        source_repo, source_ref = read_source()
        # Latest result per alert number.
        latest: dict[int, dict] = {}
        # Newest runs first.
        for run in saved_runs():
            # Only this repository.
            if run["repo"] == source_repo:
                # Each result.
                for line in run["alerts"]:
                    # Keep the newest.
                    latest.setdefault(line["alert"], {"status": line["final_status"], "run_id": run["run_id"]})
        # Alerts still queued or running in the active run.
        live = runs.get(active() or "", {})
        # Output rows.
        rows = []
        # Each alert.
        for item in items:
            # Convert fields.
            a = alert_from_api(item)
            # Known status.
            known = latest.get(a.number, {"status": "NOT_STARTED", "run_id": None})
            # Part of the active run and not finished yet.
            if a.number in live.get("alerts", []) and a.number not in live["finished"]:
                # Show as running.
                known = {"status": "RUNNING", "run_id": active()}
            # Add the row.
            instance_ref = ((item.get("most_recent_instance") or {}).get("ref") or "")
            rows.append({**a.model_dump(mode="json"), **known, "instance_ref": instance_ref,
                         "requested_ref": source_ref,
                         "ref_matches_request": refs_match(item, source_ref) if source_ref else None})
        # Return rows.
        return rows

    @app.post("/api/runs/confirm")
    def confirm(body: ConfirmRequest):
        repo, ref = authorized()
        if not repo or not ref:
            raise HTTPException(400, "Set TARGET_REPO and TARGET_REF before remediation.")
        try:
            want_ref = normalize_ref(body.ref)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.repo != repo or want_ref != normalize_ref(ref):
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
        repo, ref = authorized()
        if not repo or not ref:
            raise HTTPException(403, "Remediation is authorized only for the configured repository and branch.")
        try:
            want_ref = normalize_ref(body.ref)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.repo != repo or want_ref != normalize_ref(ref):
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
            # Missing configuration.
            except (GitHubError, LLMError) as exc:
                # Tell the user.
                raise HTTPException(400, safe(exc)) from exc
            # New run state.
            run_id = str(uuid.uuid4())
            # Live state.
            live = {"state": "running", "alerts": [a["number"] for a in chosen], "current": None,
                    "finished": [], "error": None}
            # Register it.
            runs[run_id] = live

        # Background work.
        def work():
            # Any failure is reported to the page.
            try:
                # Same loop as the CLI.
                cli.run_alerts(settings, client, orchestrator, settings.target_repo, chosen, run_id,
                               on_start=lambda n: live.update(current=n),
                               on_record=lambda line: live["finished"].append(line["alert"]))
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
    def list_runs():
        # Newest first.
        return saved_runs()

    # Progress of one run.
    @app.get("/api/runs/{run_id}")
    def run_status(run_id: str):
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
    def record(run_id: str, number: int):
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
        # Return the record.
        return clean(data)

    @app.get("/api/sources")
    def sources():
        return {
            "sources": [
                {"id": "github", "label": "GitHub repository", "available": True},
                {"id": "local", "label": "Local project folder", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
                {"id": "provider", "label": "Other Git provider", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
                {"id": "archive", "label": "Source archive URL", "available": False,
                 "reason": "Only a public GitHub repository URL is supported."},
            ],
            "connected_repo": connected.get("repo") or "",
            "connected_ref": connected.get("ref") or "",
            "remediation_repo": settings.target_repo,
            "remediation_ref": settings.target_ref,
        }

    @app.post("/api/sources/github")
    def connect_github(body: ConnectRequest):
        try:
            repo = parse_github_repo_url(body.url)
            ref = normalize_ref(body.branch)
        except GitHubUrlError as exc:
            raise HTTPException(400, str(exc)) from exc
        try:
            client = cli._github(settings)
            info = client.get_repository(repo)
            branches = client.list_branches(repo)
        except GitHubError as exc:
            raise HTTPException(502, safe(exc)) from exc
        branch_name = ref.removeprefix("refs/heads/")
        if branch_name not in branches:
            raise HTTPException(400, "That branch was not found.")
        authorized_repo, authorized_ref = authorized()
        read_only = not (repo == authorized_repo and authorized_ref and normalize_ref(authorized_ref) == ref)
        connected.update(repo=repo, ref=ref, read_only=read_only)
        store = HistoryStore(settings)
        persistence = "unavailable"
        if store.available():
            try:
                store.initialize()
                visibility = info.get("visibility") or ("private" if info.get("private") else "public")
                store.execute("upsert_source", (repo, f"https://github.com/{repo}", visibility, f"source:{repo}"))
                persistence = "complete"
            except Exception as exc:
                write_failure(settings.retrievals_dir / f"source-{repo.replace('/', '-')}",
                              f"source:{repo}", "source", safe(exc))
                persistence = "incomplete"
        return clean({
            "repo": repo,
            "ref": ref,
            "visibility": info.get("visibility") or ("private" if info.get("private") else "public"),
            "private": bool(info.get("private")),
            "default_branch": info.get("default_branch"),
            "permissions": info.get("permissions") or {},
            "read_only": read_only,
            "persistence": persistence,
        })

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

    @app.post("/api/retrievals")
    def retrieve():
        repo, ref = read_source()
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
        (folder / "session.json").write_text(json.dumps(session, indent=2), encoding="utf-8")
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
        (folder / "session.json").write_text(json.dumps(session, indent=2), encoding="utf-8")
        return clean(session)

    @app.get("/api/retrievals/latest")
    def retrieval_latest():
        session = latest_session()
        if not session:
            raise HTTPException(404, "No retrieval session yet.")
        return clean(session)

    @app.get("/api/overview")
    def overview():
        session = latest_session()
        runs_saved = saved_runs()
        findings = (session or {}).get("findings") or []
        severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in findings:
            level = finding.get("severity")
            if level in severity:
                severity[level] += 1
        store = HistoryStore(settings)
        return clean({
            "connected_repo": connected.get("repo") or "",
            "connected_ref": connected.get("ref") or "",
            "database": "available" if store.available() else "unavailable",
            "retrieval": None if not session else {
                "session_id": session["session_id"],
                "label": session["label"],
                "status": session["status"],
                "alert_count": session["alert_count"],
                "persistence": session.get("persistence", "unknown"),
            },
            "severity": severity if session else None,
            "saved_runs": len(runs_saved),
            "note": "Counts come from the latest retrieval and saved run files. SecureFix did not start a scan.",
        })

    @app.get("/api/history")
    def history():
        store = HistoryStore(settings)
        if not store.available():
            return JSONResponse({"database": "unavailable",
                                 "detail": "History is unavailable because MySQL cannot be reached."},
                                status_code=503)
        reconcile(settings, store)
        try:
            retrievals = store.fetch("list_retrievals")
            run_rows = store.fetch("list_runs")
            failures = store.fetch("list_open_failures")
        except Exception as exc:
            return JSONResponse({"database": "unavailable", "detail": safe(exc)}, status_code=503)
        incomplete = [row for row in retrievals + run_rows if not row.get("persistence_complete")]
        return clean({"database": "available", "retrievals": retrievals, "runs": run_rows,
                      "open_failures": failures, "incomplete": bool(incomplete or failures),
                      "note": "MySQL stores paths to the JSON artifacts under runs/ and retrievals/."})

    def saved_record(number: int) -> dict | None:
        for run in saved_runs():
            path = settings.runs_dir / run["run_id"] / f"alert-{number}.json"
            if path.exists():
                try:
                    return json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
        return None

    def saved_context(number: int) -> dict | None:
        for run in saved_runs():
            path = settings.runs_dir / run["run_id"] / f"context-{number}.json"
            if path.exists():
                try:
                    return json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
        path = Path(settings.retrievals_dir) / "investigations" / f"context-{number}.json"
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
        return None

    @app.get("/api/alerts/{number}/investigation")
    def investigation(number: int):
        record = saved_record(number)
        ctx = saved_context(number)
        source = "saved"
        if ctx is None:
            repo, _ref = read_source()
            try:
                client = cli._github(settings)
                alert = client.get_alert(repo, number)
                built = ContextBuilder(client, settings.context_window, settings.context_max_lines).build(
                    repo, alert, f"investigate-{number}")
            except (GitHubError, KeyError, ValueError) as exc:
                raise HTTPException(502, safe(exc)) from exc
            folder = Path(settings.retrievals_dir) / "investigations"
            folder.mkdir(parents=True, exist_ok=True)
            (folder / f"context-{number}.json").write_text(built.model_dump_json(indent=2), encoding="utf-8")
            ctx = json.loads(built.model_dump_json())
            source = "github"
        flow = ctx.get("data_flow") or []
        return clean({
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
            "note": "Attack-path steps come from saved SARIF data flow. Missing steps are unavailable.",
        })

    @app.get("/api/languages")
    def languages():
        repo, ref = read_source()
        try:
            client = cli._github(settings)
            sha = client.get_branch_sha(repo, (ref or "refs/heads/main").removeprefix("refs/heads/"))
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
        except GitHubError as exc:
            raise HTTPException(502, safe(exc)) from exc
        detected = detect_languages(paths, texts)
        detected["tree_truncated"] = truncated
        detected["adapters"] = [adapter_status(name) for name in detected["languages"]]
        detected["isolation"] = isolation_status()
        detected["codeql_cli"] = codeql_cli_status()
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
    def patch(run_id: str, number: int):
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
    def pulls():
        rows = []
        client = None
        github_ok = True
        for run in saved_runs():
            for line in run["alerts"]:
                pr = line.get("pr")
                if not pr:
                    continue
                url = pr.get("url") if isinstance(pr, dict) else pr
                number = pr.get("number") if isinstance(pr, dict) else None
                if number is None and isinstance(url, str):
                    found = re.search(r"/pull/(\d+)", url)
                    number = int(found.group(1)) if found else None
                human_approved = None
                merged = None
                github_state = "unknown"
                if number and run.get("repo") and github_ok:
                    try:
                        client = client or cli._github(settings)
                        remote = client.get_pull(run["repo"], number)
                        reviews = client.list_pull_reviews(run["repo"], number)
                        merged = bool(remote.get("merged"))
                        states = [review.get("state") for review in reviews]
                        human_approved = True if "APPROVED" in states else False if states else None
                        github_state = remote.get("state") or "unknown"
                    except Exception:
                        github_ok = False
                        github_state = "unknown"
                rows.append({
                    "run_id": run["run_id"], "repo": run["repo"], "alert": line["alert"],
                    "url": url, "ai_accepted": line.get("final_status") == "PR_CREATED",
                    "human_approved": human_approved, "merged": merged, "github_state": github_state,
                    "note": "AI accepted, human approved, and merged are separate states. SecureFix never merges.",
                })
        return rows

    @app.get("/api/intelligence")
    def intelligence():
        session = latest_session()
        runs_saved = saved_runs()
        finished = [line for run in runs_saved for line in run["alerts"]]
        accepted = [line for line in finished if line.get("final_status") == "PR_CREATED"]
        return {
            "findings": None if not session else len(session.get("findings") or []),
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
    def compare_sessions():
        root = Path(settings.retrievals_dir)
        sessions = []
        if root.exists():
            for path in root.glob("*/session.json"):
                try:
                    sessions.append(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    continue
        sessions.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        if len(sessions) < 2:
            raise HTTPException(404, "Two retrieval sessions are required for comparison.")
        def rows(session):
            out = []
            for finding in session.get("findings") or []:
                path = finding.get("path") or ""
                line = int(finding.get("line") or 0)
                out.append({**finding, "path": path, "line": line,
                            "identity": finding_identity(finding.get("repo", ""), finding.get("rule_id", ""),
                                                         path, line)})
            return out
        return compare_findings(rows(sessions[1]), rows(sessions[0]))

    @app.get("/api/audit")
    def audit():
        events = []
        for run in saved_runs():
            events.append({"kind": "run", "id": run["run_id"], "repo": run["repo"],
                           "path": str(settings.runs_dir / run["run_id"])})
        root = Path(settings.retrievals_dir)
        if root.exists():
            for path in root.glob("*/session.json"):
                events.append({"kind": "retrieval", "id": path.parent.name, "path": str(path)})
            for path in root.glob("*/persistence.json"):
                events.append({"kind": "persistence", "id": path.parent.name, "path": str(path)})
        store = HistoryStore(settings)
        database = "available" if store.available() else "unavailable"
        mysql_rows = []
        if database == "available":
            try:
                reconcile(settings, store)
                mysql_rows = store.fetch("list_retrievals") + store.fetch("list_runs")
            except Exception:
                database = "unavailable"
        return {"database": database, "events": events, "mysql": mysql_rows,
                "note": "JSON artifacts stay on disk. MySQL history is listed only when the database is available."}

    @app.post("/api/investigations")
    def batch_investigation(body: dict):
        alerts = (body or {}).get("alerts") or []
        if not isinstance(alerts, list) or not alerts or len(alerts) > 20:
            raise HTTPException(400, "Select between 1 and 20 alerts to investigate.")
        results = []
        for number in alerts:
            try:
                results.append(investigation(int(number)))
            except HTTPException as exc:
                results.append({"alert": number, "error": exc.detail})
        return {"investigations": results, "remediation_started": False}

    # The app.
    return app
