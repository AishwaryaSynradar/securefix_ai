"""LangGraph state machine for one alert: triage -> fix -> validate -> review (retry) -> draft PR."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Write trace lines as JSON.
import json
# Filesystem paths for run records.
from pathlib import Path
# Protocol = interface; TypedDict = typed graph state.
from typing import Protocol, TypedDict

# LangGraph building blocks.
from langgraph.graph import END, START, StateGraph

# Raised when an agent cannot produce a result.
from securefix.agents.base import AgentError, repair_hook
# Raised when a GitHub API call fails.
from securefix.github.client import GitHubError
# Contracts passed between the steps.
from securefix.schemas import (
    AlertContext,  # alert + code context (input)
    AttemptRecord,  # one fix attempt and its validation
    CheckStatus,  # check status values
    FinalStatus,  # final outcome of the alert
    FixProposal,  # Fix Agent output
    FixRequest,  # Fix Agent input
    FixReviewRequest,  # post-fix review input
    FixReviewResult,  # post-fix review output
    FixStatus,  # FIX_PROPOSED / CANNOT_FIX
    PreviousAttempt,  # earlier attempt sent back to the Fix Agent
    PullRequestInfo,  # created draft PR
    RemediationRecord,  # full record saved to disk
    ReviewDecision,  # ACCEPTED / REJECTED / REQUIRES_HUMAN_REVIEW
    TriageResult,  # Review Agent output
    TriageVerdict,  # REAL_ISSUE / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW
    ValidationOutcome,  # PASSED / FAILED / ERROR
    ValidationReport,  # validation result
    utcnow,  # current UTC time
)
# Records an accepted fix in the pull request.
from securefix.validation.runner import accepted_marker

# Start of that marker.
MARKER = "<!-- securefix-accepted "


# Interface for the Review Agent (lets tests pass a fake).
class ReviewAgentLike(Protocol):
    # Triage one alert.
    def run(self, ctx: AlertContext) -> TriageResult: ...

    # Independently review a validated fix.
    def review_fix(self, request: FixReviewRequest) -> FixReviewResult: ...


# Interface for the Fix Agent.
class FixAgentLike(Protocol):
    # Propose a fix.
    def run(self, request: FixRequest) -> FixProposal: ...


# Interface for the validation runner.
class ValidatorLike(Protocol):
    # Run the 8 checks on a proposal.
    def validate(self, ctx: AlertContext, triage: TriageResult, proposal: FixProposal) -> ValidationReport: ...

    # Restore the shared branch to before a pushed attempt.
    def undo(self, ctx: AlertContext, sha: str) -> str: ...


# Interface for the part of the GitHub client that opens PRs.
class PullRequestClient(Protocol):
    # Open a draft PR and return GitHub's response.
    def create_draft_pull(self, repo: str, head: str, base: str, title: str, body: str) -> dict: ...

    # Open PR between two branches, if any.
    def find_open_pull(self, repo: str, head: str, base: str) -> dict | None: ...

    # Rewrite a PR's title and body.
    def update_pull(self, repo: str, number: int, title: str, body: str) -> dict: ...


# Data passed between graph nodes; total=False means every key is optional.
class State(TypedDict, total=False):
    ctx: AlertContext  # input alert context
    triage: TriageResult  # Review Agent result
    attempts: list[AttemptRecord]  # fix attempts so far
    final_status: FinalStatus  # set when the run is finished
    status_reason: str  # why it finished this way
    pr: PullRequestInfo  # draft PR, if created


# Runs one alert through triage, fix, validation (up to 3 attempts) and draft PR.
class Orchestrator:
    # Store dependencies and build the graph.
    def __init__(
        self,
        review_agent: ReviewAgentLike,  # Agent 1
        fix_agent: FixAgentLike,  # Agent 2
        validator: ValidatorLike,  # deterministic checks
        pr_client: PullRequestClient,  # opens the draft PR
        runs_dir: Path,  # where records and traces are written
        max_attempts: int = 3,  # fix attempts before FAILED
    ):
        # Review Agent.
        self.review_agent = review_agent
        # Fix Agent.
        self.fix_agent = fix_agent
        # Validation runner.
        self.validator = validator
        # PR client.
        self.pr_client = pr_client
        # Output folder.
        self.runs_dir = runs_dir
        # Never more than 3 attempts, even if configured higher.
        self.max_attempts = min(max_attempts, 3)
        # Compiled LangGraph.
        self.graph = self._build_graph()
        # Pushed commit that has not been accepted into a PR yet.
        self._pushed: str | None = None
        # Set when the shared branch could not be restored.
        self.stopped = ""

    # ------------------------------------------------------------------ graph

    # Define nodes and edges of the state machine.
    def _build_graph(self):
        # New graph over the State type.
        g = StateGraph(State)
        # Step 1: Review Agent triage.
        g.add_node("triage", self._triage)
        # Step 2: Fix Agent proposal.
        g.add_node("fix", self._fix)
        # Step 3: deterministic validation.
        g.add_node("validate", self._validate)
        # Step 4: Review Agent post-fix review.
        g.add_node("review", self._review)
        # Step 5: open the draft PR.
        g.add_node("create_pr", self._create_pr)
        # Always start with triage.
        g.add_edge(START, "triage")
        # After triage: fix only REAL_ISSUE, otherwise stop.
        g.add_conditional_edges("triage", self._after_triage, {"fix": "fix", "end": END})
        # After fix: validate a proposal, stop on CANNOT_FIX or error.
        g.add_conditional_edges("fix", self._after_fix, {"validate": "validate", "end": END})
        # After validate: review if passed, retry fix if failed, stop otherwise.
        g.add_conditional_edges("validate", self._after_validate,
                                {"review": "review", "fix": "fix", "end": END})
        # After review: PR if accepted, retry fix if rejected, stop otherwise.
        g.add_conditional_edges("review", self._after_review,
                                {"create_pr": "create_pr", "fix": "fix", "end": END})
        # Creating the PR is the last step.
        g.add_edge("create_pr", END)
        # Compile into a runnable graph.
        return g.compile()

    # Run the graph for one alert and save the record.
    def run(self, ctx: AlertContext) -> RemediationRecord:
        # Start time.
        started = utcnow()
        # Trace the start.
        self._trace(ctx, "start", rule_id=ctx.alert.rule_id, commit_sha=ctx.commit_sha)
        # Run the graph (recursion_limit is a safety net; 3 attempts need far fewer steps).
        token = repair_hook.set(lambda error: self._trace(ctx, "repair", error=error))
        try:
            state: State = self.graph.invoke({"ctx": ctx, "attempts": []}, {"recursion_limit": 50})
        except BaseException:
            self._pushed = self._pushed or getattr(self.validator, "pending", None)
            self._undo(ctx, {})
            raise
        finally:
            repair_hook.reset(token)
        if self._pushed:
            state.update(self._undo(ctx, {}))
        # Build the record from the final state.
        record = RemediationRecord(
            run_id=ctx.run_id,  # run id
            repo=ctx.repo,  # repository
            alert_number=ctx.alert.number,  # alert number
            final_status=state["final_status"],  # outcome
            status_reason=state.get("status_reason", ""),  # explanation
            triage=state.get("triage"),  # triage result (None if triage errored)
            attempts=state.get("attempts", []),  # all fix attempts
            pr=state.get("pr"),  # draft PR, if any
            started_at=started,  # start time
            finished_at=utcnow(),  # end time
        )
        # Trace the finish.
        self._trace(ctx, "finish", final_status=record.final_status.value, reason=record.status_reason)
        # Record file path.
        path = self._run_dir(ctx) / f"alert-{ctx.alert.number}.json"
        # Save the record as JSON.
        path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        # Return it to the caller.
        return record

    # Undo the pushed attempt, or stop the whole run when that fails.
    def _undo(self, ctx: AlertContext, update: State) -> State:
        sha, self._pushed = self._pushed, None
        if not sha:
            return update
        try:
            restored = self.validator.undo(ctx, sha)
        except Exception as exc:
            branch = getattr(self.validator, "branch", "autofix")
            self.stopped = f"{branch} holds an unaccepted change ({sha[:7]}) because undoing it failed: {exc}"
            self._trace(ctx, "undo_failed", commit_sha=sha, error=str(exc))
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW, status_reason=self.stopped)
            return update
        self._trace(ctx, "undo", commit_sha=sha, restored=restored)
        return update

    # ------------------------------------------------------------------ nodes

    # Node: ask the Review Agent for a verdict.
    def _triage(self, state: State) -> State:
        # Alert context.
        ctx = state["ctx"]
        # Mark the stage as running for progress views.
        self._trace(ctx, "begin", stage="triage")
        # Call the Review Agent.
        try:
            # Triage result.
            triage = self.review_agent.run(ctx)
        # Agent could not answer.
        except AgentError as exc:
            # Trace the error.
            self._trace(ctx, "triage_error", error=str(exc))
            # Uncertain alerts go to a human.
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW, "status_reason": f"Review Agent error: {exc}"}
        # Trace the verdict.
        self._trace(ctx, "triage", verdict=triage.verdict.value, confidence=triage.confidence)
        # Store the triage result.
        update: State = {"triage": triage}
        # False positive: stop, no fix.
        if triage.verdict is TriageVerdict.FALSE_POSITIVE:
            # Finish with the agent's reason.
            update.update(final_status=FinalStatus.FALSE_POSITIVE, status_reason=triage.false_positive_reason)
        # Not sure: stop and ask a human.
        elif triage.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW:
            # Finish with the agent's summary.
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW, status_reason=triage.vulnerability_summary)
        # REAL_ISSUE leaves final_status unset, so the router goes to "fix".
        return update

    # Node: ask the Fix Agent for a diff.
    def _fix(self, state: State) -> State:
        # Current state values.
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        # Attempt number (1, 2 or 3).
        attempt = len(attempts) + 1
        # Build the Fix Agent's input.
        request = FixRequest(
            alert_context=ctx,  # alert and code
            triage=triage,  # Review Agent analysis and allowed files
            attempt=attempt,  # attempt number
            # Earlier diffs and the checks they failed, so the agent can learn from them.
            previous_attempts=[
                PreviousAttempt(
                    attempt=a.fix_proposal.attempt,  # earlier attempt number
                    unified_diff=a.fix_proposal.unified_diff,  # earlier diff
                    # Failed checks of that attempt.
                    failed_checks=a.validation_report.failed_checks() if a.validation_report else [],
                    # The reviewer's reasons, if it rejected that attempt.
                    review_feedback="\n".join([a.review.summary, *a.review.issues]) if a.review else "",
                )
                # One entry per earlier attempt.
                for a in attempts
            ],
        )
        # Mark the stage as running for progress views.
        self._trace(ctx, "begin", stage="fix", attempt=attempt)
        # Call the Fix Agent.
        try:
            # Fix proposal.
            proposal = self.fix_agent.run(request)
        # Agent could not answer.
        except AgentError as exc:
            # Trace the error.
            self._trace(ctx, "fix_error", attempt=attempt, error=str(exc))
            # Send to a human.
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW, "status_reason": f"Fix Agent error: {exc}"}
        # Trace the proposal.
        self._trace(ctx, "fix", attempt=attempt, status=proposal.status.value, files=proposal.files_changed)
        # Add the new attempt (validation report is added later).
        update: State = {"attempts": [*attempts, AttemptRecord(fix_proposal=proposal)]}
        # Agent gave up.
        if proposal.status is FixStatus.CANNOT_FIX:
            # Finish as FAILED with the agent's reason.
            update.update(final_status=FinalStatus.FAILED,
                          status_reason=f"Fix Agent returned CANNOT_FIX: {proposal.cannot_fix_reason}")
        # Return the update.
        return update

    # Node: run the deterministic checks on the latest proposal.
    def _validate(self, state: State) -> State:
        # Current state values.
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        # Latest attempt.
        current = attempts[-1]
        # Mark the stage as running for progress views.
        self._trace(ctx, "begin", stage="validate", attempt=current.fix_proposal.attempt)
        # Run all checks.
        if hasattr(self.validator, "pending"):
            self.validator.pending = None
        report = self.validator.validate(ctx, triage, current.fix_proposal)
        self._pushed = report.commit_sha if report.branch else None
        # Trace the outcome and each check's status.
        self._trace(ctx, "validate", attempt=report.attempt, overall=report.overall.value,
                    checks={c.name.value: c.status.value for c in report.checks})
        # Replace the latest attempt with a copy that includes the report.
        attempts = [*attempts[:-1], current.model_copy(update={"validation_report": report})]
        # Store the updated attempts.
        update: State = {"attempts": attempts}
        # Names of checks that did not pass.
        failed = [c.name.value for c in report.checks if c.status in (CheckStatus.FAILED, CheckStatus.ERROR)]
        # Infrastructure problem: send to a human, do not use up an attempt.
        if report.overall is ValidationOutcome.ERROR:
            # The actual error messages, so the cause (for example a 403) is visible in the result.
            errors = "; ".join(f"{c.name.value}: {c.details}" for c in report.checks if c.status is CheckStatus.ERROR)
            # Finish as NEEDS_HUMAN_REVIEW.
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW,
                          status_reason=f"Validation infrastructure error on attempt {report.attempt}: "
                                        f"{errors or failed}")
        # Fix failed and no attempts left.
        elif report.overall is ValidationOutcome.FAILED and len(attempts) >= self.max_attempts:
            # Finish as FAILED.
            update.update(final_status=FinalStatus.FAILED,
                          status_reason=f"Validation failed on all {self.max_attempts} attempts; last: {failed}")
        # Leave no rejected change on the shared branch.
        if report.overall is not ValidationOutcome.PASSED:
            return self._undo(ctx, update)
        # Otherwise final_status stays unset: the router picks review (passed) or retry (failed).
        return update

    # Node: independently review a fix that passed every deterministic check.
    def _review(self, state: State) -> State:
        # Current state values.
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        # Latest attempt and its proposal.
        current = attempts[-1]
        # The proposal under review.
        fix = current.fix_proposal
        # Mark the stage as running for progress views.
        self._trace(ctx, "begin", stage="review", attempt=fix.attempt)
        # Only the code change and the evidence; the Fix Agent's explanation stays out.
        request = FixReviewRequest(alert_context=ctx, triage=triage, attempt=fix.attempt,
                                   # The change as applied and the validation evidence.
                                   files_changed=fix.files_changed, unified_diff=fix.unified_diff,
                                   validation_report=current.validation_report)
        # Call the Review Agent.
        try:
            # Review result.
            review = self.review_agent.review_fix(request)
        # Agent could not answer.
        except AgentError as exc:
            # Trace the error.
            self._trace(ctx, "review_error", attempt=fix.attempt, error=str(exc))
            # Send to a human.
            return self._undo(ctx, {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW,
                                    "status_reason": f"Post-fix review error: {exc}"})
        # Trace the decision.
        self._trace(ctx, "review", attempt=fix.attempt, decision=review.decision.value,
                    confidence=review.confidence)
        # Store the review on the latest attempt.
        update: State = {"attempts": [*attempts[:-1], current.model_copy(update={"review": review})]}
        # Uncertain review.
        if review.decision is ReviewDecision.REQUIRES_HUMAN_REVIEW:
            # Finish as NEEDS_HUMAN_REVIEW.
            update.update(final_status=FinalStatus.NEEDS_HUMAN_REVIEW, status_reason=review.summary)
        # Rejected and no attempts left.
        elif review.decision is ReviewDecision.REJECTED and len(attempts) >= self.max_attempts:
            # Finish as FAILED.
            update.update(final_status=FinalStatus.FAILED,
                          status_reason=f"Review Agent rejected attempt {fix.attempt} of {self.max_attempts}: "
                                        f"{review.summary}")
        # A change that was not accepted is taken off the shared branch.
        if review.decision is not ReviewDecision.ACCEPTED:
            return self._undo(ctx, update)
        # Return the update.
        return update

    # Node: open a draft PR for the validated branch (never merges).
    def _create_pr(self, state: State) -> State:
        # Current state values.
        ctx, triage, attempts = state["ctx"], state["triage"], state["attempts"]
        # Report of the passing attempt.
        report = attempts[-1].validation_report
        # Review of that attempt.
        review = attempts[-1].review
        # Guard: never open a PR without both a full validation pass and an accepted review.
        if (report.overall is not ValidationOutcome.PASSED or review is None
                or review.decision is not ReviewDecision.ACCEPTED):
            # Stop here.
            return {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW,
                    "status_reason": "PR blocked: fix is not both validated and accepted"}
        # Mark the stage as running for progress views.
        self._trace(ctx, "begin", stage="create_pr", attempt=report.attempt)
        # Base branch name without "refs/heads/".
        base = ctx.base_ref.removeprefix("refs/heads/")
        # PR title.
        title = f"[SecureFix] Fix {ctx.alert.rule_id} in {ctx.alert.location.path} (alert #{ctx.alert.number})"
        # Call GitHub.
        body = build_pr_body(ctx, triage, attempts)
        try:
            pr = self.pr_client.find_open_pull(ctx.repo, report.branch, base)
            if pr is None:
                # Open the draft PR from the autofix branch to the base branch.
                pr = self.pr_client.create_draft_pull(ctx.repo, report.branch, base, title, body)
                done = "draft PR opened"
            else:
                if not pr.get("draft"):
                    raise GitHubError(f"pull request #{pr['number']} is not a draft")
                # Add this fix to the shared draft PR.
                merged = append_pr_body(pr.get("body") or "", ctx, body)
                count = merged.count(MARKER)
                pr = self.pr_client.update_pull(ctx.repo, pr["number"], f"[SecureFix] Fix {count} CodeQL alerts",
                                                merged)
                done = "added to the open draft PR"
        # GitHub refused.
        except GitHubError as exc:
            # Trace the error.
            self._trace(ctx, "pr_error", error=str(exc))
            return self._undo(ctx, {"final_status": FinalStatus.NEEDS_HUMAN_REVIEW,
                                    "status_reason": f"PR creation failed and the change was undone: {exc}"})
        # The commit stays on the shared branch.
        self._pushed = None
        if hasattr(self.validator, "pending"):
            self.validator.pending = None
        # PR details (draft is always True).
        info = PullRequestInfo(url=pr["html_url"], number=pr["number"], draft=True)
        # Trace the PR URL.
        self._trace(ctx, "pr", url=info.url)
        # Finish as PR_CREATED.
        return {"pr": info, "final_status": FinalStatus.PR_CREATED,
                "status_reason": f"All validation checks passed and review accepted attempt {report.attempt}; "
                                 f"{done}."}

    # ---------------------------------------------------------------- routing

    # After triage: stop if finished, otherwise fix.
    @staticmethod
    def _after_triage(state: State) -> str:
        # final_status is set for FALSE_POSITIVE, NEEDS_HUMAN_REVIEW or error.
        return "end" if "final_status" in state else "fix"

    # After fix: stop if finished, otherwise validate.
    @staticmethod
    def _after_fix(state: State) -> str:
        # final_status is set for CANNOT_FIX or error.
        return "end" if "final_status" in state else "validate"

    # After validate: stop, open PR or retry.
    @staticmethod
    def _after_validate(state: State) -> str:
        # Finished (error or out of attempts).
        if "final_status" in state:
            # Stop.
            return "end"
        # Latest report.
        report = state["attempts"][-1].validation_report
        # Review only after full validation passed; otherwise try another fix.
        return "review" if report.overall is ValidationOutcome.PASSED else "fix"

    # After review: stop, open PR or retry.
    @staticmethod
    def _after_review(state: State) -> str:
        # Finished (human review, error or out of attempts).
        if "final_status" in state:
            # Stop.
            return "end"
        # PR only when accepted; otherwise try another fix.
        return "create_pr" if state["attempts"][-1].review.decision is ReviewDecision.ACCEPTED else "fix"

    # ------------------------------------------------------------------ trace

    # Folder for this run (created if missing).
    def _run_dir(self, ctx: AlertContext) -> Path:
        # runs/<run_id>
        path = self.runs_dir / ctx.run_id
        # Create it and any parents.
        path.mkdir(parents=True, exist_ok=True)
        # Return the folder.
        return path

    # Append one event to the alert's trace file (JSON Lines).
    def _trace(self, ctx: AlertContext, event: str, **data) -> None:
        # One JSON object: timestamp, alert number, event name and extra data.
        line = json.dumps({"ts": utcnow().isoformat(), "alert": ctx.alert.number, "event": event, **data})
        # Open the trace file in append mode.
        with open(self._run_dir(ctx) / f"alert-{ctx.alert.number}.trace.jsonl", "a", encoding="utf-8") as fh:
            # Write the line.
            fh.write(line + "\n")


# Build the Markdown body of the draft PR from the alert, triage and final attempt.
def build_pr_body(ctx: AlertContext, triage: TriageResult, attempts: list[AttemptRecord]) -> str:
    # The passing attempt.
    final = attempts[-1]
    # Its fix proposal.
    fix = final.fix_proposal
    # The Fix Agent's explanation.
    exp = fix.explanation
    # CWE list as text.
    cwe = ", ".join(ctx.alert.cwe) or "no CWE"
    # Severity as text ("n/a" if missing).
    severity = getattr(ctx.alert.security_severity_level, "value", "n/a")
    # Post-fix review.
    rev = final.review
    # One line per quoted piece of code.
    quotes = "\n".join(f"- `{e.path}`: `{e.code.strip()}` ({e.reason})" for e in rev.code_evidence)
    # One table row per check (first line of details only).
    rows = "\n".join(
        f"| {c.name.value} | {c.status.value} | {c.details.splitlines()[0] if c.details else ''} |"
        for c in final.validation_report.checks
    )
    # PR body sections: warning, alert, triage, fix explanation, validation table, run id.
    return f"""> Draft PR opened by SecureFix AI. A human must review it. SecureFix never merges.

{accepted_marker(ctx.alert.number, final.validation_report.commit_sha)}
# Alert #{ctx.alert.number}: {ctx.alert.rule_id}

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

## Post-fix review (Review Agent, {rev.model}, {rev.prompt_version})
- **Decision:** {rev.decision.value} (confidence {rev.confidence:.2f})
- **Summary:** {rev.summary}
{quotes}

Run `{ctx.run_id}`.
"""


# Add another accepted fix to the shared pull request.
def append_pr_body(existing: str, ctx: AlertContext, body: str) -> str:
    section = body[body.index(MARKER):]
    merged = f"{existing.rstrip()}\n\n---\n\n{section}"
    if len(merged) > 65_000:
        raise GitHubError(f"the shared pull request has no room to describe alert #{ctx.alert.number}")
    return merged
