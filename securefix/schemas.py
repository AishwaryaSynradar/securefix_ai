"""JSON contracts shared by the agents, validation and GitHub layers.

These Pydantic models are the single source of truth. `python -m securefix.schemas`
exports them as JSON Schema files into `schemas/`.
"""

# Allow type hints to refer to classes that are defined later in this file.
from __future__ import annotations

# Used to write the exported JSON Schema files.
import json
# Used for UTC timestamps in the final audit record.
from datetime import UTC, datetime
# Base class for all fixed-value fields (verdicts, statuses, check names).
from enum import Enum
# Used to build the output folder path for exported schemas.
from pathlib import Path
# Lets a field accept only specific literal values.
from typing import Literal

# Pydantic gives us validation, JSON parsing and JSON Schema export.
from pydantic import BaseModel, ConfigDict, Field, model_validator


# Return the current time in UTC (used as a default for timestamps).
def utcnow() -> datetime:
    # Timezone-aware "now" so records are unambiguous.
    return datetime.now(UTC)


# Base class for every contract below.
class Contract(BaseModel):
    # Reject unknown fields so agents cannot sneak in extra keys (e.g. "approved": true).
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


# CodeQL "security severity" levels for security alerts.
class SecuritySeverity(str, Enum):
    LOW = "low"  # lowest security severity
    MEDIUM = "medium"  # medium security severity
    HIGH = "high"  # high security severity
    CRITICAL = "critical"  # highest security severity


# Severities that make a new alert fail the "no_new_alerts" check.
MEDIUM_OR_HIGHER = {SecuritySeverity.MEDIUM, SecuritySeverity.HIGH, SecuritySeverity.CRITICAL}


# Verdicts the Review Agent (Agent 1) can return.
class TriageVerdict(str, Enum):
    REAL_ISSUE = "REAL_ISSUE"  # genuine vulnerability -> goes to the Fix Agent
    FALSE_POSITIVE = "FALSE_POSITIVE"  # not exploitable -> stop, no code change
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"  # uncertain -> stop, a human decides


# Results the Fix Agent (Agent 2) can return.
class FixStatus(str, Enum):
    FIX_PROPOSED = "FIX_PROPOSED"  # a diff was produced
    CANNOT_FIX = "CANNOT_FIX"  # the agent could not produce a safe fix


# Decisions the Review Agent can make about a validated fix.
class ReviewDecision(str, Enum):
    ACCEPTED = "ACCEPTED"  # code and evidence support the fix -> draft PR
    REJECTED = "REJECTED"  # fix is wrong or incomplete -> retry with feedback
    REQUIRES_HUMAN_REVIEW = "REQUIRES_HUMAN_REVIEW"  # uncertain -> stop, a human decides


# Names of the 8 deterministic validation checks, in the order they run.
class CheckName(str, Enum):
    POLICY = "policy"  # allowed files, size limits, no suppression
    SANDBOX_APPLY = "sandbox_apply"  # the diff applies cleanly
    COMPILE = "compile"  # changed Python files compile
    RUFF = "ruff"  # no new lint violations
    TESTS = "tests"  # regression tests still pass
    CODEQL_RESCAN = "codeql_rescan"  # CodeQL analysed the pushed commit
    ALERT_RESOLVED = "alert_resolved"  # the original alert is gone on the branch
    NO_NEW_ALERTS = "no_new_alerts"  # no new medium-or-higher alerts


# All 8 checks must be present (and passing) for a fix to be accepted.
REQUIRED_CHECKS: tuple[CheckName, ...] = tuple(CheckName)


# Result of a single validation check.
class CheckStatus(str, Enum):
    PASSED = "PASSED"  # check succeeded
    FAILED = "FAILED"  # the fix is wrong -> retry with feedback
    SKIPPED = "SKIPPED"  # check was not run
    ERROR = "ERROR"  # infrastructure problem -> human review, no retry
    RUNNING = "RUNNING"  # check is in progress
    PENDING = "PENDING"  # check has not started
    NOT_APPLICABLE = "NOT_APPLICABLE"  # check does not apply
    NOT_CONFIGURED = "NOT_CONFIGURED"  # required tool is missing
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"  # a person must decide


# Overall result of one validation run.
class ValidationOutcome(str, Enum):
    PASSED = "PASSED"  # every required check passed -> draft PR
    FAILED = "FAILED"  # at least one check failed -> retry
    ERROR = "ERROR"  # infrastructure error or missing check -> human review


# Final state of one alert after the whole pipeline.
class FinalStatus(str, Enum):
    PR_CREATED = "PR_CREATED"  # validated fix, draft PR opened
    FALSE_POSITIVE = "FALSE_POSITIVE"  # Review Agent said not exploitable
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"  # uncertain or infrastructure error
    FAILED = "FAILED"  # CANNOT_FIX or 3 failed attempts


# ---------------------------------------------------------------------------
# AlertContext: GitHub layer -> Review Agent
# ---------------------------------------------------------------------------


# A position in a source file.
class Location(Contract):
    path: str  # repository-relative file path
    start_line: int = Field(ge=1)  # first line (1-based)
    end_line: int = Field(ge=1)  # last line (1-based)
    start_column: int | None = None  # optional first column
    end_column: int | None = None  # optional last column


# One CodeQL alert, reduced to the fields the agents need.
class Alert(Contract):
    number: int = Field(ge=1)  # GitHub alert number
    rule_id: str  # CodeQL query id, e.g. py/sql-injection
    rule_description: str = ""  # short rule description
    security_severity_level: SecuritySeverity | None = None  # None for non-security rules
    cwe: list[str] = Field(default_factory=list)  # e.g. ["CWE-89"]
    message: str = ""  # alert message from CodeQL
    html_url: str = ""  # link to the alert on GitHub
    location: Location  # primary location of the alert


# One step of the CodeQL data-flow path from source to sink.
class DataFlowStep(Contract):
    step: int = Field(ge=1)  # position in the path, starting at 1
    kind: Literal["source", "step", "sink"]  # first, middle or last step
    path: str  # file of this step
    start_line: int = Field(ge=1)  # first line of this step
    end_line: int = Field(ge=1)  # last line of this step
    snippet: str = ""  # source code at this step
    message: str = ""  # CodeQL's description of this step


# A window of source code sent to the agents.
class CodeSnippet(Contract):
    path: str  # file the code comes from
    start_line: int = Field(ge=1)  # first line of the window
    end_line: int = Field(ge=1)  # last line of the window
    content: str  # the code itself


# Everything the agents know about one alert.
class AlertContext(Contract):
    run_id: str  # id of this SecureFix run
    repo: str = Field(pattern=r"^[\w.-]+/[\w.-]+$")  # "owner/name"
    base_ref: str  # branch the alert was found on, e.g. refs/heads/main
    commit_sha: str  # commit the alert was found on
    alert: Alert  # the alert itself
    data_flow: list[DataFlowStep] = Field(default_factory=list)  # empty if SARIF was unavailable
    code_context: list[CodeSnippet] = Field(default_factory=list)  # code around the alert and flow
    context_truncated: bool = False  # True if some code was cut to fit size limits


# ---------------------------------------------------------------------------
# TriageResult: Review Agent output
# ---------------------------------------------------------------------------


# One line of code the Review Agent cites as proof.
class Evidence(Contract):
    path: str  # file of the cited line
    line: int = Field(ge=1)  # cited line number
    reason: str  # why this line matters


# How the Fix Agent should fix a REAL_ISSUE.
class RemediationGuidance(Contract):
    strategy: str  # standard secure fix for this CWE
    allowed_files: list[str] = Field(default_factory=list)  # only these files may change
    constraints: list[str] = Field(default_factory=list)  # behaviour that must not change


# Output of the Review Agent (pre-fix triage).
class TriageResult(Contract):
    alert_number: int  # alert this verdict belongs to (set by code)
    verdict: TriageVerdict  # REAL_ISSUE / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW
    confidence: float = Field(ge=0.0, le=1.0)  # model confidence 0..1
    vulnerability_summary: str  # plain explanation (downgrade reasons are appended here)
    source: str = ""  # where untrusted data enters
    sink: str = ""  # where it is used dangerously
    exploit_scenario: str = ""  # concrete attack example
    evidence: list[Evidence] = Field(default_factory=list)  # cited lines
    false_positive_reason: str | None = None  # required for FALSE_POSITIVE
    remediation_guidance: RemediationGuidance | None = None  # required for REAL_ISSUE
    prompt_version: str = ""  # prompt version used (set by code)
    model: str = ""  # model used (set by code)

    # Runs after the fields are parsed to check verdict-specific rules.
    @model_validator(mode="after")
    def _verdict_fields(self) -> TriageResult:
        # Short name for readability.
        guidance = self.remediation_guidance
        # A REAL_ISSUE must say which files the Fix Agent may touch.
        if self.verdict is TriageVerdict.REAL_ISSUE and (guidance is None or not guidance.allowed_files):
            # Reject the output so the agent gets one repair attempt.
            raise ValueError("REAL_ISSUE requires remediation_guidance with at least one allowed file")
        # A FALSE_POSITIVE must explain why.
        if self.verdict is TriageVerdict.FALSE_POSITIVE and not self.false_positive_reason:
            # Reject the output so the agent gets one repair attempt.
            raise ValueError("FALSE_POSITIVE requires false_positive_reason")
        # All rules satisfied.
        return self


# ---------------------------------------------------------------------------
# FixRequest / FixProposal: orchestrator <-> Fix Agent
# ---------------------------------------------------------------------------


# A validation check that failed on an earlier attempt.
class FailedCheck(Contract):
    name: CheckName  # which check failed
    details: str  # error output for the Fix Agent


# One earlier Fix Agent attempt and why it was rejected.
class PreviousAttempt(Contract):
    attempt: int = Field(ge=1)  # attempt number
    unified_diff: str  # the rejected diff
    failed_checks: list[FailedCheck] = Field(default_factory=list)  # why it was rejected
    review_feedback: str = ""  # why the Review Agent rejected it, if it did


# Input to the Fix Agent.
class FixRequest(Contract):
    alert_context: AlertContext  # same context the Review Agent saw
    triage: TriageResult  # the Review Agent's verdict and guidance
    attempt: int = Field(ge=1, le=3)  # 1, 2 or 3 (hard limit of 3 attempts)
    previous_attempts: list[PreviousAttempt] = Field(default_factory=list)  # feedback for retries

    # Runs after the fields are parsed.
    @model_validator(mode="after")
    def _only_real_issues(self) -> FixRequest:
        # The Fix Agent must never run on an unconfirmed alert.
        if self.triage.verdict is not TriageVerdict.REAL_ISSUE:
            # Refuse to build the request.
            raise ValueError("Fix Agent only accepts alerts triaged as REAL_ISSUE")
        # Request is valid.
        return self


# Structured explanation of a proposed fix.
class FixExplanation(Contract):
    root_cause: str  # what made the code vulnerable
    change_summary: str  # what the diff changes
    why_secure: str  # why the new code is safe
    functional_impact: str  # effect on behaviour (ideally none)


# Output of the Fix Agent.
class FixProposal(Contract):
    alert_number: int  # alert being fixed (set by code)
    attempt: int = Field(ge=1)  # attempt number (set by code)
    status: FixStatus  # FIX_PROPOSED or CANNOT_FIX
    files_changed: list[str] = Field(default_factory=list)  # files touched by the diff
    unified_diff: str = ""  # the change in unified diff format
    explanation: FixExplanation | None = None  # required for FIX_PROPOSED
    cannot_fix_reason: str | None = None  # required for CANNOT_FIX
    prompt_version: str = ""  # prompt version used (set by code)
    model: str = ""  # model used (set by code)

    # Runs after the fields are parsed to check status-specific rules.
    @model_validator(mode="after")
    def _status_fields(self) -> FixProposal:
        # A proposed fix must include the diff, the files and the explanation.
        if self.status is FixStatus.FIX_PROPOSED:
            # Any missing part makes the proposal invalid.
            if not self.unified_diff.strip() or not self.files_changed or self.explanation is None:
                # Reject so the agent gets one repair attempt.
                raise ValueError("FIX_PROPOSED requires unified_diff, files_changed and explanation")
        # CANNOT_FIX must give a reason.
        elif not self.cannot_fix_reason:
            # Reject so the agent gets one repair attempt.
            raise ValueError("CANNOT_FIX requires cannot_fix_reason")
        # Proposal is valid.
        return self


# ---------------------------------------------------------------------------
# ValidationReport: deterministic validation output
# ---------------------------------------------------------------------------


# Result of one validation check.
class CheckResult(Contract):
    name: CheckName  # which check
    status: CheckStatus  # PASSED / FAILED / SKIPPED / ERROR
    details: str = ""  # human-readable output
    duration_s: float = 0.0  # how long the check took


# A CodeQL alert that appeared only on the autofix branch.
class NewAlert(Contract):
    number: int  # GitHub alert number
    rule_id: str  # CodeQL query id
    security_severity_level: SecuritySeverity | None = None  # severity of the new alert
    path: str  # file of the new alert
    line: int  # line of the new alert


# Output of one validation run for one fix attempt.
class ValidationReport(Contract):
    alert_number: int  # alert being fixed
    attempt: int = Field(ge=1)  # attempt number
    branch: str | None = None  # autofix branch (set once pushed)
    commit_sha: str | None = None  # pushed commit (set once pushed)
    overall: ValidationOutcome  # PASSED / FAILED / ERROR
    checks: list[CheckResult] = Field(default_factory=list)  # all 8 checks, in order
    new_alerts: list[NewAlert] = Field(default_factory=list)  # alerts introduced by the fix
    feedback_for_fix_agent: str = ""  # failed check details for the next attempt

    # Return the checks that did not pass, in the shape the Fix Agent expects.
    def failed_checks(self) -> list[FailedCheck]:
        # Build one FailedCheck per FAILED or ERROR check.
        return [
            # Copy name and details.
            FailedCheck(name=c.name, details=c.details)
            # Go through every check result.
            for c in self.checks
            # Keep only checks that did not pass.
            if c.status in (CheckStatus.FAILED, CheckStatus.ERROR)
        ]


# ---------------------------------------------------------------------------
# FixReviewRequest / FixReviewResult: orchestrator <-> Review Agent (post-fix)
# ---------------------------------------------------------------------------


# Input to the post-fix review. The Fix Agent's explanation is left out on purpose.
class FixReviewRequest(Contract):
    alert_context: AlertContext  # original alert and code
    triage: TriageResult  # what was wrong and the constraints on the fix
    attempt: int = Field(ge=1, le=3)  # attempt being reviewed
    files_changed: list[str]  # files the fix touches
    unified_diff: str  # the actual code change
    validation_report: ValidationReport  # deterministic evidence


# Code the Review Agent quotes to support its decision.
class CodeEvidence(Contract):
    path: str  # file the quote comes from
    code: str  # exact code from the context or the diff
    reason: str  # what this code proves
    source: Literal["original", "modified", "diff"] | None = None  # where the quote was found (set by code)


# Explanations required before a fix is accepted.
class ReviewReasoning(Contract):
    vulnerability: str = ""  # the underlying weakness
    root_cause_correction: str = ""  # how the root cause was removed
    code_change: str = ""  # what the diff actually changes
    alternative_attack_paths: str = ""  # other ways to reach the weakness and why they fail
    functionality_preservation: str = ""  # why valid behaviour is kept
    validation_summary: str = ""  # what the checks show and do not show


# Output of the post-fix review.
class FixReviewResult(Contract):
    alert_number: int  # alert reviewed (set by code)
    attempt: int = Field(ge=1)  # attempt reviewed (set by code)
    decision: ReviewDecision  # ACCEPTED / REJECTED / REQUIRES_HUMAN_REVIEW
    confidence: float = Field(ge=0.0, le=1.0)  # model confidence 0..1
    summary: str  # plain explanation (downgrade reasons are appended here)
    code_evidence: list[CodeEvidence] = Field(default_factory=list)  # quoted code
    validation_evidence: list[CheckName] = Field(default_factory=list)  # checks relied on
    issues: list[str] = Field(default_factory=list)  # problems found; feedback for a retry
    reasoning: ReviewReasoning | None = None  # None in older records
    prompt_version: str = ""  # prompt version used (set by code)
    model: str = ""  # model used (set by code)

    # Runs after the fields are parsed to check decision-specific rules.
    @model_validator(mode="after")
    def _decision_fields(self) -> FixReviewResult:
        # Every decision needs an explanation.
        if not self.summary.strip():
            # Reject so the agent gets one repair attempt.
            raise ValueError("summary must not be empty")
        # A rejection must say what to change on the next attempt.
        if self.decision is ReviewDecision.REJECTED and not any(i.strip() for i in self.issues):
            # Reject so the agent gets one repair attempt.
            raise ValueError("REJECTED requires at least one issue")
        # Review is valid.
        return self


# ---------------------------------------------------------------------------
# RemediationRecord: final audit record per alert
# ---------------------------------------------------------------------------


# One Fix Agent attempt together with its validation result.
class AttemptRecord(Contract):
    fix_proposal: FixProposal  # what the Fix Agent proposed
    validation_report: ValidationReport | None = None  # None if validation never ran (CANNOT_FIX)
    review: FixReviewResult | None = None  # None if the post-fix review never ran


# The draft pull request created for a validated fix.
class PullRequestInfo(Contract):
    url: str  # PR link
    number: int  # PR number
    draft: Literal[True] = True  # always True: SecureFix only opens draft PRs


# Final audit record for one alert, written to runs/{run_id}/alert-{n}.json.
class RemediationRecord(Contract):
    run_id: str  # id of this SecureFix run
    repo: str  # "owner/name"
    alert_number: int  # alert this record is about
    final_status: FinalStatus  # PR_CREATED / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW / FAILED
    status_reason: str = ""  # human-readable reason
    triage: TriageResult | None = None  # None if the Review Agent could not run
    attempts: list[AttemptRecord] = Field(default_factory=list)  # every fix attempt
    pr: PullRequestInfo | None = None  # set only when a draft PR was created
    started_at: datetime = Field(default_factory=utcnow)  # when processing started
    finished_at: datetime | None = None  # when processing finished


# All contracts by file name, used for JSON Schema export and tests.
CONTRACTS: dict[str, type[BaseModel]] = {
    "alert_context": AlertContext,  # GitHub layer -> Review Agent
    "triage_result": TriageResult,  # Review Agent output
    "fix_request": FixRequest,  # orchestrator -> Fix Agent
    "fix_proposal": FixProposal,  # Fix Agent output
    "validation_report": ValidationReport,  # validation output
    "fix_review_request": FixReviewRequest,  # orchestrator -> Review Agent (post-fix)
    "fix_review_result": FixReviewResult,  # Review Agent post-fix output
    "remediation_record": RemediationRecord,  # final audit record
}


# Write every contract as a JSON Schema file into out_dir.
def export_json_schemas(out_dir: Path) -> list[Path]:
    # Create the folder if it does not exist.
    out_dir.mkdir(parents=True, exist_ok=True)
    # Collect the paths we write.
    written = []
    # Go through every contract.
    for name, model in CONTRACTS.items():
        # Target file, e.g. schemas/triage_result.schema.json.
        path = out_dir / f"{name}.schema.json"
        # Generate the schema with Pydantic and save it as pretty JSON.
        path.write_text(json.dumps(model.model_json_schema(), indent=2) + "\n", encoding="utf-8")
        # Remember the written file.
        written.append(path)
    # Return all written files.
    return written


# Run with `python -m securefix.schemas` to regenerate schemas/*.schema.json.
if __name__ == "__main__":
    # Repository root (two levels above this file).
    root = Path(__file__).resolve().parent.parent
    # Export and print each written file.
    for p in export_json_schemas(root / "schemas"):
        # Show the path relative to the repository root.
        print(p.relative_to(root))
