"""JSON contracts shared by the agents, validation and GitHub layers.

These Pydantic models are the single source of truth. `python -m securefix.schemas`
exports them as JSON Schema files into `schemas/`.
"""

from __future__ import annotations

import json
from datetime import datetime, UTC
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class SecuritySeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


MEDIUM_OR_HIGHER = {SecuritySeverity.MEDIUM, SecuritySeverity.HIGH, SecuritySeverity.CRITICAL}


class TriageVerdict(str, Enum):
    REAL_ISSUE = "REAL_ISSUE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"


class FixStatus(str, Enum):
    FIX_PROPOSED = "FIX_PROPOSED"
    CANNOT_FIX = "CANNOT_FIX"


class CheckName(str, Enum):
    POLICY = "policy"
    SANDBOX_APPLY = "sandbox_apply"
    COMPILE = "compile"
    RUFF = "ruff"
    TESTS = "tests"
    CODEQL_RESCAN = "codeql_rescan"
    ALERT_RESOLVED = "alert_resolved"
    NO_NEW_ALERTS = "no_new_alerts"


REQUIRED_CHECKS: tuple[CheckName, ...] = tuple(CheckName)


class CheckStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class ValidationOutcome(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    ERROR = "ERROR"


class FinalStatus(str, Enum):
    PR_CREATED = "PR_CREATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"
    FAILED = "FAILED"


# ---------------------------------------------------------------------------
# AlertContext: GitHub layer -> Review Agent
# ---------------------------------------------------------------------------


class Location(Contract):
    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_column: int | None = None
    end_column: int | None = None


class Alert(Contract):
    number: int = Field(ge=1)
    rule_id: str
    rule_description: str = ""
    security_severity_level: SecuritySeverity | None = None
    cwe: list[str] = Field(default_factory=list)
    message: str = ""
    html_url: str = ""
    location: Location


class DataFlowStep(Contract):
    step: int = Field(ge=1)
    kind: Literal["source", "step", "sink"]
    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    snippet: str = ""
    message: str = ""


class CodeSnippet(Contract):
    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    content: str


class AlertContext(Contract):
    run_id: str
    repo: str = Field(pattern=r"^[\w.-]+/[\w.-]+$")
    base_ref: str
    commit_sha: str
    alert: Alert
    data_flow: list[DataFlowStep] = Field(default_factory=list)
    code_context: list[CodeSnippet] = Field(default_factory=list)
    context_truncated: bool = False


# ---------------------------------------------------------------------------
# TriageResult: Review Agent output
# ---------------------------------------------------------------------------


class Evidence(Contract):
    path: str
    line: int = Field(ge=1)
    reason: str


class RemediationGuidance(Contract):
    strategy: str
    allowed_files: list[str] = Field(default_factory=list)
    constraints: list[str] = Field(default_factory=list)


class TriageResult(Contract):
    alert_number: int
    verdict: TriageVerdict
    confidence: float = Field(ge=0.0, le=1.0)
    vulnerability_summary: str
    source: str = ""
    sink: str = ""
    exploit_scenario: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    false_positive_reason: str | None = None
    remediation_guidance: RemediationGuidance | None = None
    prompt_version: str = ""
    model: str = ""

    @model_validator(mode="after")
    def _verdict_fields(self) -> TriageResult:
        guidance = self.remediation_guidance
        if self.verdict is TriageVerdict.REAL_ISSUE and (guidance is None or not guidance.allowed_files):
            raise ValueError("REAL_ISSUE requires remediation_guidance with at least one allowed file")
        if self.verdict is TriageVerdict.FALSE_POSITIVE and not self.false_positive_reason:
            raise ValueError("FALSE_POSITIVE requires false_positive_reason")
        return self


# ---------------------------------------------------------------------------
# FixRequest / FixProposal: orchestrator <-> Fix Agent
# ---------------------------------------------------------------------------


class FailedCheck(Contract):
    name: CheckName
    details: str


class PreviousAttempt(Contract):
    attempt: int = Field(ge=1)
    unified_diff: str
    failed_checks: list[FailedCheck] = Field(default_factory=list)


class FixRequest(Contract):
    alert_context: AlertContext
    triage: TriageResult
    attempt: int = Field(ge=1, le=3)
    previous_attempts: list[PreviousAttempt] = Field(default_factory=list)

    @model_validator(mode="after")
    def _only_real_issues(self) -> FixRequest:
        if self.triage.verdict is not TriageVerdict.REAL_ISSUE:
            raise ValueError("Fix Agent only accepts alerts triaged as REAL_ISSUE")
        return self


class FixExplanation(Contract):
    root_cause: str
    change_summary: str
    why_secure: str
    functional_impact: str


class FixProposal(Contract):
    alert_number: int
    attempt: int = Field(ge=1)
    status: FixStatus
    files_changed: list[str] = Field(default_factory=list)
    unified_diff: str = ""
    explanation: FixExplanation | None = None
    cannot_fix_reason: str | None = None
    prompt_version: str = ""
    model: str = ""

    @model_validator(mode="after")
    def _status_fields(self) -> FixProposal:
        if self.status is FixStatus.FIX_PROPOSED:
            if not self.unified_diff.strip() or not self.files_changed or self.explanation is None:
                raise ValueError("FIX_PROPOSED requires unified_diff, files_changed and explanation")
        elif not self.cannot_fix_reason:
            raise ValueError("CANNOT_FIX requires cannot_fix_reason")
        return self


# ---------------------------------------------------------------------------
# ValidationReport: deterministic validation output
# ---------------------------------------------------------------------------


class CheckResult(Contract):
    name: CheckName
    status: CheckStatus
    details: str = ""
    duration_s: float = 0.0


class NewAlert(Contract):
    number: int
    rule_id: str
    security_severity_level: SecuritySeverity | None = None
    path: str
    line: int


class ValidationReport(Contract):
    alert_number: int
    attempt: int = Field(ge=1)
    branch: str | None = None
    commit_sha: str | None = None
    overall: ValidationOutcome
    checks: list[CheckResult] = Field(default_factory=list)
    new_alerts: list[NewAlert] = Field(default_factory=list)
    feedback_for_fix_agent: str = ""

    def failed_checks(self) -> list[FailedCheck]:
        return [
            FailedCheck(name=c.name, details=c.details)
            for c in self.checks
            if c.status in (CheckStatus.FAILED, CheckStatus.ERROR)
        ]


# ---------------------------------------------------------------------------
# RemediationRecord: final audit record per alert
# ---------------------------------------------------------------------------


class AttemptRecord(Contract):
    fix_proposal: FixProposal
    validation_report: ValidationReport | None = None


class PullRequestInfo(Contract):
    url: str
    number: int
    draft: Literal[True] = True


class RemediationRecord(Contract):
    run_id: str
    repo: str
    alert_number: int
    final_status: FinalStatus
    status_reason: str = ""
    triage: TriageResult | None = None
    attempts: list[AttemptRecord] = Field(default_factory=list)
    pr: PullRequestInfo | None = None
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None


CONTRACTS: dict[str, type[BaseModel]] = {
    "alert_context": AlertContext,
    "triage_result": TriageResult,
    "fix_request": FixRequest,
    "fix_proposal": FixProposal,
    "validation_report": ValidationReport,
    "remediation_record": RemediationRecord,
}


def export_json_schemas(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, model in CONTRACTS.items():
        path = out_dir / f"{name}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2) + "\n", encoding="utf-8")
        written.append(path)
    return written


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    for p in export_json_schemas(root / "schemas"):
        print(p.relative_to(root))
