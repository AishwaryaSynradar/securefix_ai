"""Command line entry point: `securefix alerts|triage|run`."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import uuid
from pathlib import Path

from securefix.agents import FixAgent, ReviewAgent
from securefix.config import Settings, load_settings
from securefix.github import GitHubClient, GitHubError
from securefix.github.context import ContextBuilder
from securefix.llm import LLMError, OpenAIJSONClient
from securefix.orchestrator import Orchestrator
from securefix.schemas import AlertContext
from securefix.validation.codeql_verify import CodeQLVerifier
from securefix.validation.runner import ValidationRunner
from securefix.validation.sandbox import DockerExecutor, LocalExecutor, Sandbox


def _github(settings: Settings) -> GitHubClient:
    return GitHubClient(settings.github_token, settings.github_api_url)


def _review_agent(settings: Settings) -> ReviewAgent:
    llm = OpenAIJSONClient(settings.openai_api_key)
    return ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold)


def build_orchestrator(settings: Settings, client: GitHubClient, sandbox_mode: str) -> Orchestrator:
    llm = OpenAIJSONClient(settings.openai_api_key)
    executor = DockerExecutor(settings.sandbox_image) if sandbox_mode == "docker" else LocalExecutor()
    validator = ValidationRunner(
        client,
        Sandbox(executor),
        CodeQLVerifier(client, settings.codeql_timeout_s, settings.codeql_poll_s),
        settings.workspaces_dir,
        settings.max_files_changed,
        settings.max_changed_lines,
    )
    return Orchestrator(
        ReviewAgent(llm, settings.openai_model_review, settings.triage_confidence_threshold),
        FixAgent(llm, settings.openai_model_fix),
        validator,
        client,
        settings.runs_dir,
        settings.max_attempts,
    )


def cmd_alerts(args, settings: Settings) -> int:
    for a in _github(settings).list_alerts(args.repo, ref=settings.target_ref or None):
        loc = a["most_recent_instance"]["location"]
        level = a["rule"].get("security_severity_level") or "-"
        print(f"#{a['number']:<4} {level:<9} {a['rule']['id']:<35} {loc['path']}:{loc['start_line']}")
    return 0


def cmd_triage(args, settings: Settings) -> int:
    ctx = AlertContext.model_validate_json(Path(args.context).read_text(encoding="utf-8"))
    result = _review_agent(settings).run(ctx)
    print(result.model_dump_json(indent=2))
    return 0


def cmd_run(args, settings: Settings) -> int:
    if args.sandbox == "local":
        print("WARNING: local sandbox runs target code on this machine without isolation (dev only).",
              file=sys.stderr)
    client = _github(settings)
    orchestrator = build_orchestrator(settings, client, args.sandbox)
    builder = ContextBuilder(client)

    alerts = client.list_alerts(args.repo, ref=settings.target_ref or None)
    if not args.all:
        wanted = set(args.alert)
        alerts = [a for a in alerts if a["number"] in wanted]
        missing = wanted - {a["number"] for a in alerts}
        if missing:
            print(f"Not open CodeQL alerts in {args.repo}: {sorted(missing)}", file=sys.stderr)
    alerts = alerts[: args.max_alerts]

    run_id = str(uuid.uuid4())
    print(f"Run {run_id}: {len(alerts)} alert(s) in {args.repo}")
    summary = []
    for alert in alerts:
        ctx = builder.build(args.repo, alert, run_id)
        record = orchestrator.run(ctx)
        line = {"alert": record.alert_number, "rule": ctx.alert.rule_id, "final_status": record.final_status.value,
                "attempts": len(record.attempts), "pr": record.pr.url if record.pr else None,
                "reason": record.status_reason}
        summary.append(line)
        print(f"  #{line['alert']:<4} {line['final_status']:<19} attempts={line['attempts']} "
              f"{line['pr'] or line['reason'][:100]}")

    out = settings.runs_dir / run_id
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Records: {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securefix", description="Autonomous Secure Code Remediation")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("alerts", help="list open CodeQL alerts")
    p.add_argument("--repo", help="owner/name (default: TARGET_REPO)")

    p = sub.add_parser("triage", help="run only the Review Agent on an AlertContext JSON file")
    p.add_argument("--context", required=True)

    p = sub.add_parser("run", help="triage, fix, validate and open draft PRs")
    p.add_argument("--repo", help="owner/name (default: TARGET_REPO)")
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("--alert", type=int, nargs="+", help="alert number(s)")
    target.add_argument("--all", action="store_true", help="all open CodeQL alerts")
    p.add_argument("--max-alerts", type=int, default=10)
    p.add_argument("--sandbox", choices=["docker", "local"], default="docker")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    settings = load_settings()
    if args.command in ("alerts", "run"):
        args.repo = args.repo or settings.target_repo
        if not args.repo:
            parser.error("--repo is required when TARGET_REPO is not set")
    handlers = {"alerts": cmd_alerts, "triage": cmd_triage, "run": cmd_run}
    try:
        return handlers[args.command](args, settings)
    except (GitHubError, LLMError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
