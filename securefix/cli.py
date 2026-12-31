"""Command line entry point: `securefix alerts|triage|run|ui`."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Command line argument parsing.
import argparse
# Write the run summary as JSON.
import json
# Optional verbose logging.
import logging
# stderr output and exit codes.
import sys
# Unique run ids.
import uuid
# Filesystem paths.
from pathlib import Path

# The two AI agents.
from securefix.agents import FixAgent, ReviewAgent
# Settings loaded from .env.
from securefix.config import Settings, load_settings
# GitHub client and its error type.
from securefix.github import GitHubClient, GitHubError
# Builds the AlertContext for an alert.
from securefix.github.context import ContextBuilder
# OpenAI client and its error type.
from securefix.llm import LLMError, OpenAIJSONClient
# The LangGraph state machine.
from securefix.orchestrator import Orchestrator
# Contracts for the `triage` input and for alerts that cannot be read.
from securefix.schemas import AlertContext, FinalStatus, RemediationRecord, utcnow
# CodeQL rescan checks.
from securefix.validation.codeql_verify import CodeQLVerifier
# Runs all 8 checks.
from securefix.validation.runner import ValidationRunner
# Local sandbox and its executor.
from securefix.validation.sandbox import LocalExecutor, Sandbox


# Create a GitHub client from settings.
def connected_repository(settings: Settings) -> dict | None:
    from securefix.store import HistoryStore

    store = HistoryStore(settings)
    if not store.available():
        return None
    store.initialize()
    return store.selected_repository()


def _github(settings: Settings) -> GitHubClient:
    row = connected_repository(settings) or {}
    token = row.get("github_token") or ""
    api_url = row.get("github_api_url") or "https://api.github.com"
    return GitHubClient(token, api_url)


# Create only the Review Agent (used by the `triage` command).
def _review_agent(settings: Settings) -> ReviewAgent:
    # OpenAI client.
    llm = OpenAIJSONClient(settings.openai_api_key)
    # Review Agent with its model and confidence threshold.
    return ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold)


# Wire together agents, validation and GitHub into one Orchestrator.
def build_orchestrator(settings: Settings, client: GitHubClient) -> Orchestrator:
    # One OpenAI client shared by both agents.
    llm = OpenAIJSONClient(settings.openai_api_key)
    # Fixes are tested on this machine.
    executor = LocalExecutor()
    # Validation runner with all checks.
    validator = ValidationRunner(
        client,  # GitHub client
        Sandbox(executor),  # checks 2-5
        CodeQLVerifier(client, settings.codeql_timeout_s, settings.codeql_poll_s),  # checks 6-8
        settings.workspaces_dir,  # download folder
        settings.max_files_changed,  # policy file limit
        settings.max_changed_lines,  # policy line limit
        settings.autofix_branch,  # shared fix branch
    )
    # Build the orchestrator.
    return Orchestrator(
        ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold),  # Agent 1
        FixAgent(llm, settings.openai_model_fix, settings.max_files_changed, settings.max_changed_lines),  # Agent 2
        validator,  # deterministic checks
        client,  # opens draft PRs
        settings.runs_dir,  # output folder
        settings.max_attempts,  # retry limit (capped at 3)
    )


# `securefix alerts`: print open CodeQL alerts.
def cmd_alerts(args, settings: Settings) -> int:
    # Each open alert on the target branch.
    row = connected_repository(settings) or {}
    for a in _github(settings).list_alerts(args.repo, ref=row.get("branch") or None):
        # Where the alert is.
        loc = a["most_recent_instance"]["location"]
        # Severity, or "-" if none.
        level = a["rule"].get("security_severity_level") or "-"
        # One aligned line per alert.
        print(f"#{a['number']:<4} {level:<9} {a['rule']['id']:<35} {loc['path']}:{loc['start_line']}")
    # Success exit code.
    return 0


# `securefix triage`: run only the Review Agent on a saved AlertContext file.
def cmd_triage(args, settings: Settings) -> int:
    # Load and validate the context file.
    ctx = AlertContext.model_validate_json(Path(args.context).read_text(encoding="utf-8"))
    # Run the Review Agent.
    result = _review_agent(settings).run(ctx)
    # Print the TriageResult as JSON.
    print(result.model_dump_json(indent=2))
    # Success exit code.
    return 0


# Hide configured secrets in text.
def mask(settings: Settings, text: str) -> str:
    for secret in (getattr(settings, "openai_api_key", ""), getattr(settings, "github_token", ""),
                   getattr(settings, "mysql_password", "")):
        if secret:
            text = text.replace(secret, "***")
    return text


# Record an alert that stopped unexpectedly, unless it already has a record.
def _record_crash(settings: Settings, out: Path, run_id: str, repo: str, alert: dict, rule: str,
                  exc: Exception) -> RemediationRecord:
    number = alert["number"]
    path = out / f"alert-{number}.json"
    if path.exists():
        return RemediationRecord.model_validate_json(path.read_text(encoding="utf-8"))
    reason = mask(settings, f"Unexpected error: {str(exc) or type(exc).__name__}")
    now = utcnow()
    record = RemediationRecord(run_id=run_id, repo=repo, alert_number=number,
                               final_status=FinalStatus.NEEDS_HUMAN_REVIEW, status_reason=reason, finished_at=now)
    path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    trace = out / f"alert-{number}.trace.jsonl"
    events = [] if trace.exists() else [{"event": "start", "rule_id": rule}]
    events.append({"event": "finish", "final_status": record.final_status.value, "reason": reason, "crashed": True})
    with open(trace, "a", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps({"ts": now.isoformat(), "alert": number, **e}) + "\n")
    return record


# Save a record and trace for an alert whose context could not be built, so the run can continue.
def _context_failure(out: Path, repo: str, alert: dict, run_id: str, exc: Exception,
                     # Values that must never be written to disk.
                     secrets: tuple[str, ...]) -> RemediationRecord:
    # Error text.
    error = str(exc)
    # Mask each configured secret.
    for secret in filter(None, secrets):
        # Replace it.
        error = error.replace(secret, "***")
    # A person has to look at this alert.
    record = RemediationRecord(run_id=run_id, repo=repo, alert_number=alert["number"],
                               # Final status and cause.
                               final_status=FinalStatus.NEEDS_HUMAN_REVIEW,
                               # Explain what failed.
                               status_reason=f"Could not read the alert context: {error}", finished_at=utcnow())
    # Events in the same format as the orchestrator's trace, for the dashboard.
    events = [
        # The failed stage.
        {"event": "context_error", "error": error, "rule_id": (alert.get("rule") or {}).get("id", "")},
        # The outcome.
        {"event": "finish", "final_status": record.final_status.value, "reason": record.status_reason},
    ]
    # One JSON line per event.
    (out / f"alert-{alert['number']}.trace.jsonl").write_text(
        # Add timestamp and alert number.
        "".join(json.dumps({"ts": utcnow().isoformat(), "alert": alert["number"], **e}) + "\n" for e in events),
        # Text encoding.
        encoding="utf-8")
    # The full record.
    (out / f"alert-{alert['number']}.json").write_text(record.model_dump_json(indent=2), encoding="utf-8")
    # Return it for the summary.
    return record


# Run the pipeline for each alert, save summary.json and call on_record after each one.
def run_alerts(settings: Settings, client: GitHubClient, orchestrator: Orchestrator, repo: str,
               # Optional callbacks report progress to the caller.
               alerts: list[dict], run_id: str, on_start=lambda number: None, on_record=lambda line: None,
               ref: str = "") -> Path:
    # Context builder.
    builder = ContextBuilder(client, getattr(settings, "context_window", 15),
                             getattr(settings, "context_max_lines", 200))
    # Run output folder.
    out = settings.runs_dir / run_id
    # Create it up front.
    out.mkdir(parents=True, exist_ok=True)
    # One summary line per alert.
    summary = []
    # Process alerts one by one.
    for alert in alerts:
        # Report which alert is being read.
        on_start(alert["number"])
        # Rule id, known even if the context cannot be built.
        rule = (alert.get("rule") or {}).get("id", "")
        try:
            try:
                # Build the context (code, data flow).
                prepare = getattr(getattr(orchestrator, "validator", None), "prepare", None)
                on = prepare(repo, alert, run_id) if prepare else None
                ctx = builder.build(repo, alert, run_id, on) if on else builder.build(repo, alert, run_id)
            # Missing file, API error or unexpected alert data.
            except (GitHubError, KeyError, ValueError) as exc:
                # Keep any record that already exists.
                if (out / f"alert-{alert['number']}.json").exists():
                    raise
                record = _context_failure(out, repo, alert, run_id, exc,
                                          # Keys to mask.
                                          (getattr(settings, "github_token", ""),
                                           getattr(settings, "openai_api_key", "")))
            else:
                rule = ctx.alert.rule_id
                (out / f"context-{ctx.alert.number}.json").write_text(ctx.model_dump_json(indent=2),
                                                                        encoding="utf-8")
                # Run triage, fix, validation, review and PR.
                record = orchestrator.run(ctx)
        # One broken alert must not stop the rest.
        except Exception as exc:
            stopped = getattr(orchestrator, "stopped", "")
            record = _record_crash(settings, out, run_id, repo, alert, rule,
                                   GitHubError(f"{stopped}; original error: {exc}") if stopped else exc)
        # Short summary of the result.
        line = {"alert": record.alert_number, "rule": rule, "final_status": record.final_status.value,
                "attempts": len(record.attempts), "pr": record.pr.url if record.pr else None,
                "reason": record.status_reason}
        # Add to the summary list.
        summary.append(line)
        # Save the summary so far, so progress survives an interruption.
        (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        # Report the finished alert.
        on_record(line)
        # The shared branch could not be cleaned up, so later alerts cannot use it.
        if getattr(orchestrator, "stopped", ""):
            raise GitHubError(orchestrator.stopped)
    # Save the summary (also for an empty run).
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    # Keep the JSON record even if MySQL history cannot be written.
    try:
        from securefix.store import record_run
        record_run(settings, run_id, repo, ref or getattr(settings, "target_ref", "") or "")
    except Exception:
        pass
    # Return the output folder.
    return out


# `securefix run`: full pipeline for the selected alerts.
def cmd_run(args, settings: Settings) -> int:
    # Warn that local mode has no isolation.
    print("WARNING: target code runs on this machine as your user. Use only trusted repositories.",
          file=sys.stderr)
    # Remediation stays on the runtime authorized repository.
    row = connected_repository(settings)
    if not row or row.get("repo") != args.repo:
        print("error: remediation is authorized only for the connected repository", file=sys.stderr)
        return 2
    # GitHub client.
    client = _github(settings)
    # Full pipeline.
    orchestrator = build_orchestrator(settings, client)

    # Open alerts on the target branch.
    alerts = client.list_alerts(args.repo, ref=row.get("branch") or None)
    # Only specific alerts requested.
    if not args.all:
        # Requested alert numbers.
        wanted = set(args.alert)
        # Keep only those.
        alerts = [a for a in alerts if a["number"] in wanted]
        # Requested numbers that are not open alerts.
        missing = wanted - {a["number"] for a in alerts}
        # Tell the user.
        if missing:
            # Message to stderr.
            print(f"Not open CodeQL alerts in {args.repo}: {sorted(missing)}", file=sys.stderr)
    # Respect the --max-alerts limit.
    alerts = alerts[: args.max_alerts]

    # One id for this whole run.
    run_id = str(uuid.uuid4())
    # Header line.
    print(f"Run {run_id}: {len(alerts)} alert(s) in {args.repo}")
    # Print each result: the PR URL, or the reason if there is no PR.
    def show(line: dict) -> None:
        # One aligned line per alert.
        print(f"  #{line['alert']:<4} {line['final_status']:<19} attempts={line['attempts']} "
              f"{line['pr'] or line['reason']}")

    # Process the alerts.
    out = run_alerts(settings, client, orchestrator, args.repo, alerts, run_id, on_record=show,
                     ref=row.get("branch") or "")
    # Tell the user where the records are.
    print(f"Records: {out}")
    # Success exit code.
    return 0


# `securefix ui`: serve the dashboard on this machine only.
def cmd_ui(args, settings: Settings) -> int:
    # Imported here so the other commands do not load the web stack.
    import uvicorn

    # The dashboard API.
    from securefix.api import create_app

    import socket
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", args.port))
        except OSError:
            print(f"error: port {args.port} is in use. Try: securefix ui --port {args.port + 1}", file=sys.stderr)
            return 2
    # Tell the user where to go.
    print(f"SecureFix dashboard: http://127.0.0.1:{args.port}")
    # Serve on localhost only.
    uvicorn.run(create_app(settings), host="127.0.0.1", port=args.port, log_level="warning")
    # Success exit code.
    return 0


# Parse arguments and run the chosen command.
def main(argv: list[str] | None = None) -> int:
    # Top-level parser.
    parser = argparse.ArgumentParser(prog="securefix", description="Autonomous Secure Code Remediation")
    # -v turns on INFO logging.
    parser.add_argument("-v", "--verbose", action="store_true")
    # A subcommand is required.
    sub = parser.add_subparsers(dest="command", required=True)

    # `alerts` subcommand.
    p = sub.add_parser("alerts", help="list open CodeQL alerts")
    # Optional repo (defaults to TARGET_REPO).
    p.add_argument("--repo", help="owner/name (default: TARGET_REPO)")

    # `triage` subcommand.
    p = sub.add_parser("triage", help="run only the Review Agent on an AlertContext JSON file")
    # Path to the AlertContext JSON file.
    p.add_argument("--context", required=True)

    # `run` subcommand.
    p = sub.add_parser("run", help="triage, fix, validate and open draft PRs")
    # Optional repo (defaults to TARGET_REPO).
    p.add_argument("--repo", help="owner/name (default: TARGET_REPO)")
    # Exactly one of --alert or --all.
    target = p.add_mutually_exclusive_group(required=True)
    # Specific alert numbers.
    target.add_argument("--alert", type=int, nargs="+", help="alert number(s)")
    # All open alerts.
    target.add_argument("--all", action="store_true", help="all open CodeQL alerts")
    # Safety limit on alerts per run.
    p.add_argument("--max-alerts", type=int, default=10)

    # `ui` subcommand.
    p = sub.add_parser("ui", help="open the local dashboard")
    # Local port.
    p.add_argument("--port", type=int, default=8000)

    # Parse the command line.
    args = parser.parse_args(argv)
    # Set the log level.
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    # Load settings from .env and environment.
    settings = load_settings()
    # Commands that need a repository.
    if args.command in ("alerts", "run"):
        # Fall back to TARGET_REPO from .env.
        row = connected_repository(settings)
        args.repo = args.repo or ((row or {}).get("repo") or "")
        # Still no repo.
        if not args.repo:
            # Print usage and exit.
            parser.error("--repo is required when no repository is connected")
    # Command name -> function.
    handlers = {"alerts": cmd_alerts, "triage": cmd_triage, "run": cmd_run, "ui": cmd_ui}
    # Run the command; known API errors give exit code 2.
    try:
        # Call the handler.
        return handlers[args.command](args, settings)
    # GitHub or OpenAI failed.
    except (GitHubError, LLMError) as exc:
        # Short error message.
        print(f"error: {exc}", file=sys.stderr)
        # Error exit code.
        return 2


# Run main() when executed as a script.
if __name__ == "__main__":
    # Exit with main's return code.
    sys.exit(main())
