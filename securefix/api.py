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

    # Open alerts of the target repository.
    def open_alerts() -> tuple:
        # A repository is required.
        if not settings.target_repo:
            # Tell the user.
            raise HTTPException(400, "Set TARGET_REPO in .env and restart the dashboard.")
        # Fetch them.
        try:
            # GitHub client.
            client = cli._github(settings)
            # Client and alerts.
            return client, client.list_alerts(settings.target_repo, ref=settings.target_ref or None)
        # GitHub failed.
        except GitHubError as exc:
            # Pass on the message.
            raise HTTPException(502, safe(exc)) from exc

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
        return {"repo": settings.target_repo, "ref": settings.target_ref, "max_attempts": settings.max_attempts,
                "active_run": active()}

    # Open alerts with their latest SecureFix status.
    @app.get("/api/alerts")
    def alerts():
        # Fetch alerts.
        _, items = open_alerts()
        # Latest result per alert number.
        latest: dict[int, dict] = {}
        # Newest runs first.
        for run in saved_runs():
            # Only this repository.
            if run["repo"] == settings.target_repo:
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
            rows.append({**a.model_dump(mode="json"), **known})
        # Return rows.
        return rows

    # Start a run in the background.
    @app.post("/api/runs", status_code=202)
    def start(body: RunRequest):
        # One start at a time.
        with lock:
            # Another run is going.
            if active():
                # Refuse.
                raise HTTPException(409, "A run is already in progress.")
            # Fetch current alerts.
            client, items = open_alerts()
            # Requested numbers.
            wanted = set(body.alerts)
            # Matching alerts.
            chosen = [a for a in items if a["number"] in wanted]
            # Some are gone.
            if len(chosen) != len(wanted):
                # Refuse.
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

    # The app.
    return app
