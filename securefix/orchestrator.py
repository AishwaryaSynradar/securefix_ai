"""LangGraph state machine for one alert: triage -> fix -> validate (retry) -> draft PR."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol, TypedDict

from langgraph.graph import END, START, StateGraph

from securefix.agents.base import AgentError
from securefix.github.client import GitHubError
from securefix.schemas import (
    AlertContext,
    AttemptRecord,
    CheckStatus,
    FinalStatus,
    FixProposal,
    FixRequest,
    FixStatus,
    PreviousAttempt,
    PullRequestInfo,
    RemediationRecord,
    TriageResult,
    TriageVerdict,
    ValidationOutcome,
    ValidationReport,
    utcnow,
)


class ReviewAgentLike(Protocol):
    def run(self, ctx: AlertContext) -> TriageResult: ...


class FixAgentLike(Protocol):
    def run(self, request: FixRequest) -> FixProposal: ...


class ValidatorLike(Protocol):
    def validate(self, ctx: AlertContext, triage: TriageResult, proposal: FixProposal) -> ValidationReport: ...


class PullRequestClient(Protocol):
    def create_draft_pull(self, repo: str, head: str, base: str, title: str, body: str) -> dict: ...


class State(TypedDict, total=False):
    ctx: AlertContext
    triage: TriageResult
    attempts: list[AttemptRecord]
    final_status: FinalStatus
    status_reason: str
    pr: PullRequestInfo


class Orchestrator:
    def __init__(
        self,
        review_agent: ReviewAgentLike,
        fix_agent: FixAgentLike,
        validator: ValidatorLike,
        pr_client: PullRequestClient,
        runs_dir: Path,
        max_attempts: int = 3,
    ):
        self.review_agent = review_agent
        self.fix_agent = fix_agent
        self.validator = validator
        self.pr_client = pr_client
        self.runs_dir = runs_dir
        self.max_attempts = min(max_attempts, 3)
        self.graph = self._build_graph()

    # ------------------------------------------------------------------ graph

    def _build_graph(self):
        g = StateGraph(State)
        g.add_node("triage", self._triage)
        g.add_node("fix", self._fix)
        g.add_node("validate", self._validate)
        g.add_node("create_pr", self._create_pr)
        g.add_edge(START, "triage")
        g.add_conditional_edges("triage", self._after_triage, {"fix": "fix", "end": END})
        g.add_conditional_edges("fix", self._after_fix, {"validate": "validate", "end": END})
        g.add_conditional_edges("validate", self._after_validate,
                                {"create_pr": "create_pr", "fix": "fix", "end": END})
        g.add_edge("create_pr", END)
        return g.compile()

    def run(self, ctx: AlertContext) -> RemediationRecord:
        started = utcnow()
        self._trace(ctx, "start", rule_id=ctx.alert.rule_id, commit_sha=ctx.commit_sha)
        state: State = self.graph.invoke({"ctx": ctx, "attempts": []}, {"recursion_limit": 50})
        record = RemediationRecord(
            run_id=ctx.run_id,
            repo=ctx.repo,
            alert_number=ctx.alert.number,
            final_status=state["final_status"],
            status_reason=state.get("status_reason", ""),
            triage=state.get("triage"),
            attempts=state.get("attempts", []),
            pr=state.get("pr"),
            started_at=started,
            finished_at=utcnow(),
        )
        self._trace(ctx, "finish", final_status=record.final_status.value, reason=record.status_reason)
        path = self._run_dir(ctx) / f"alert-{ctx.alert.number}.json"
        path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        return record

    # ------------------------------------------------------------------ nodes

    def _triage(self, state: State) -> State:
        ctx = state["ctx"]
        try:
            triage = self.review_agent.run(ctx)
        except AgentError as exc:
            self._trace(ctx, "triage_error", error=str(exc))
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW, "status_reason": f"Review Agent error: {exc}"}
        self._trace(ctx, "triage", verdict=triage.verdict.value, confidence=triage.confidence)
        update: State = {"triage": triage}
        if triage.verdict is TriageVerdict.FALSE_POSITIVE:
            update.update(final_status=FinalStatus.FALSE_POSITIVE, status_reason=triage.false_positive_reason)
        elif triage.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW:
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW, status_reason=triage.vulnerability_summary)
        return update

    def _fix(self, state: State) -> State:
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        attempt = len(attempts) + 1
        request = FixRequest(
            alert_context=ctx,
            triage=triage,
            attempt=attempt,
            previous_attempts=[
                PreviousAttempt(
                    attempt=a.fix_proposal.attempt,
                    unified_diff=a.fix_proposal.unified_diff,
                    failed_checks=a.validation_report.failed_checks() if a.validation_report else [],
                )
                for a in attempts
            ],
        )
        try:
            proposal = self.fix_agent.run(request)
        except AgentError as exc:
            self._trace(ctx, "fix_error", attempt=attempt, error=str(exc))
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW, "status_reason": f"Fix Agent error: {exc}"}
        self._trace(ctx, "fix", attempt=attempt, status=proposal.status.value, files=proposal.files_changed)
        update: State = {"attempts": [*attempts, AttemptRecord(fix_proposal=proposal)]}
        if proposal.status is FixStatus.CANNOT_FIX:
            update.update(final_status=FinalStatus.FAILED,
                          status_reason=f"Fix Agent returned CANNOT_FIX: {proposal.cannot_fix_reason}")
        return update

    def _validate(self, state: State) -> State:
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        current = attempts[-1]
        report = self.validator.validate(ctx, triage, current.fix_proposal)
        self._trace(ctx, "validate", attempt=report.attempt, overall=report.overall.value,
                    checks={c.name.value: c.status.value for c in report.checks})
        attempts = [*attempts[:-1], current.model_copy(update={"validation_report": report})]
        update: State = {"attempts": attempts}
        failed = [c.name.value for c in report.checks if c.status in (CheckStatus.FAILED, CheckStatus.ERROR)]
        if report.overall is ValidationOutcome.ERROR:
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW,
                          status_reason=f"Validation infrastructure error on attempt {report.attempt}: {failed}")
        elif report.overall is ValidationOutcome.FAILED and len(attempts) >= self.max_attempts:
            update.update(final_status=FinalStatus.FAILED,
                          status_reason=f"Validation failed on all {self.max_attempts} attempts; last: {failed}")
        return update

    def _create_pr(self, state: State) -> State:
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        report = attempts[-1].validation_report
        base = ctx.base_ref.removeprefix("refs/heads/")
        title = f"[SecureFix] Fix {ctx.alert.rule_id} in {ctx.alert.location.path} (alert #{ctx.alert.number})"
        try:
            pr = self.pr_client.create_draft_pull(ctx.repo, report.branch, base, title,
                                                  build_pr_body(ctx, triage, attempts))
        except GitHubError as exc:
            self._trace(ctx, "pr_error", error=str(exc))
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW,
                    "status_reason": f"Validated branch {report.branch} is ready but PR creation failed: {exc}"}
        info = PullRequestInfo(url=pr["html_url"], number=pr["number"], draft=True)
        self._trace(ctx, "pr", url=info.url)
        return {"pr": info, "final_status": FinalStatus.PR_CREATED,
                "status_reason": f"All validation checks passed on attempt {report.attempt}; draft PR opened."}

    # ---------------------------------------------------------------- routing

    @staticmethod
    def _after_triage(state: State) -> str:
        return "end" if "final_status" in state else "fix"

    @staticmethod
    def _after_fix(state: State) -> str:
        return "end" if "final_status" in state else "validate"

    @staticmethod
    def _after_validate(state: State) -> str:
        if "final_status" in state:
            return "end"
        report = state["attempts"][-1].validation_report
        return "create_pr" if report.overall is ValidationOutcome.PASSED else "fix"

    # ------------------------------------------------------------------ trace

    def _run_dir(self, ctx: AlertContext) -> Path:
        path = self.runs_dir / ctx.run_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _trace(self, ctx: AlertContext, event: str, **data) -> None:
        line = json.dumps({"ts": utcnow().isoformat(), "alert": ctx.alert.number, "event": event, **data})
        with open(self._run_dir(ctx) / f"alert-{ctx.alert.number}.trace.jsonl", "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def build_pr_body(ctx: AlertContext, triage: TriageResult, attempts: list[AttemptRecord]) -> str:
    final = attempts[-1]
    fix = final.fix_proposal
    exp = fix.explanation
    cwe = ", ".join(ctx.alert.cwe) or "no CWE"
    severity = getattr(ctx.alert.security_severity_level, "value", "n/a")
    rows = "\n".join(
        f"| {c.name.value} | {c.status.value} | {c.details.splitlines()[0] if c.details else ''} |"
        for c in final.validation_report.checks
    )
    return f"""> Draft PR opened by SecureFix AI. A human must review it. SecureFix never merges.

## Alert
- **Rule:** `{ctx.alert.rule_id}` ({cwe}), severity {severity}
- **Location:** `{ctx.alert.location.path}:{ctx.alert.location.start_line}`
- **Alert:** {ctx.alert.html_url}

## Triage (Review Agent, {triage.model}, {triage.prompt_version})
- **Verdict:** {triage.verdict.value} (confidence {triage.confidence:.2f})
- **Summary:** {triage.vulnerability_summary}
- **Source:** {triage.source}
- **Sink:** {triage.sink}
- **Exploit scenario:** {triage.exploit_scenario}

## Fix (Fix Agent, {fix.model}, {fix.prompt_version}, attempt {fix.attempt} of max 3)
- **Root cause:** {exp.root_cause}
- **Change:** {exp.change_summary}
- **Why it is secure:** {exp.why_secure}
- **Functional impact:** {exp.functional_impact}

## Deterministic validation
| Check | Status | Details |
|---|---|---|
{rows}

Run `{ctx.run_id}`.
"""
