"""Command line entry point: `securefix alerts|triage|run`."""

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
# Contract for the `triage` command input.
from securefix.schemas import AlertContext
# CodeQL rescan checks.
from securefix.validation.codeql_verify import CodeQLVerifier
# Runs all 8 checks.
from securefix.validation.runner import ValidationRunner
# Sandbox and its two executors.
from securefix.validation.sandbox import DockerExecutor, LocalExecutor, Sandbox


# Create a GitHub client from settings.
def _github(settings: Settings) -> GitHubClient:
    # Token and API URL from .env.
    return GitHubClient(settings.github_token, settings.github_api_url)


# Create only the Review Agent (used by the `triage` command).
def _review_agent(settings: Settings) -> ReviewAgent:
    # OpenAI client.
    llm = OpenAIJSONClient(settings.openai_api_key)
    # Review Agent with its model and confidence threshold.
    return ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold)


# Wire together agents, validation and GitHub into one Orchestrator.
def build_orchestrator(settings: Settings, client: GitHubClient, sandbox_mode: str) -> Orchestrator:
    # One OpenAI client shared by both agents.
    llm = OpenAIJSONClient(settings.openai_api_key)
    # Docker sandbox, or the unsafe local one for development.
    executor = DockerExecutor(settings.sandbox_image) if sandbox_mode == "docker" else LocalExecutor()
    # Validation runner with all checks.
    validator = ValidationRunner(
        client,  # GitHub client
        Sandbox(executor),  # checks 2-5
        CodeQLVerifier(client, settings.codeql_timeout_s, settings.codeql_poll_s),  # checks 6-8
        settings.workspaces_dir,  # download folder
        settings.max_files_changed,  # policy file limit
        settings.max_changed_lines,  # policy line limit
    )
    # Build the orchestrator.
    return Orchestrator(
        ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold),  # Agent 1
        FixAgent(llm, settings.openai_model_fix),  # Agent 2
        validator,  # deterministic checks
        client,  # opens draft PRs
        settings.runs_dir,  # output folder
        settings.max_attempts,  # retry limit (capped at 3)
    )


# `securefix alerts`: print open CodeQL alerts.
def cmd_alerts(args, settings: Settings) -> int:
    # Each open alert on the target branch.
    for a in _github(settings).list_alerts(args.repo, ref=settings.target_ref or None):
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


# `securefix run`: full pipeline for the selected alerts.
def cmd_run(args, settings: Settings) -> int:
    # Warn that local mode has no isolation.
    if args.sandbox == "local":
        # Warning goes to stderr.
        print("WARNING: local sandbox runs target code on this machine without isolation (dev only).",
              file=sys.stderr)
    # GitHub client.
    client = _github(settings)
    # Full pipeline.
    orchestrator = build_orchestrator(settings, client, args.sandbox)
    # Context builder.
    builder = ContextBuilder(client)

    # Open alerts on the target branch.
    alerts = client.list_alerts(args.repo, ref=settings.target_ref or None)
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
    # One summary line per alert.
    summary = []
    # Process alerts one by one.
    for alert in alerts:
        # Build the context (code, data flow).
        ctx = builder.build(args.repo, alert, run_id)
        # Run triage, fix, validation and PR.
        record = orchestrator.run(ctx)
        # Short summary of the result.
        line = {"alert": record.alert_number, "rule": ctx.alert.rule_id, "final_status": record.final_status.value,
                "attempts": len(record.attempts), "pr": record.pr.url if record.pr else None,
                "reason": record.status_reason}
        # Add to the summary list.
        summary.append(line)
        # Print the PR URL, or the reason if there is no PR.
        print(f"  #{line['alert']:<4} {line['final_status']:<19} attempts={line['attempts']} "
              f"{line['pr'] or line['reason'][:100]}")

    # Run output folder.
    out = settings.runs_dir / run_id
    # Create it (it may not exist if there were no alerts).
    out.mkdir(parents=True, exist_ok=True)
    # Save the summary.
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    # Tell the user where the records are.
    print(f"Records: {out}")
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
    # Sandbox mode (Docker by default).
    p.add_argument("--sandbox", choices=["docker", "local"], default="docker")

    # Parse the command line.
    args = parser.parse_args(argv)
    # Set the log level.
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    # Load settings from .env and environment.
    settings = load_settings()
    # Commands that need a repository.
    if args.command in ("alerts", "run"):
        # Fall back to TARGET_REPO from .env.
        args.repo = args.repo or settings.target_repo
        # Still no repo.
        if not args.repo:
            # Print usage and exit.
            parser.error("--repo is required when TARGET_REPO is not set")
    # Command name -> function.
    handlers = {"alerts": cmd_alerts, "triage": cmd_triage, "run": cmd_run}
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
