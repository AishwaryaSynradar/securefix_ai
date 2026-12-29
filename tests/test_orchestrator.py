import json

import pytest

from securefix.agents import AgentError
from securefix.github import GitHubError
from securefix.orchestrator import Orchestrator
from securefix.schemas import (
    REQUIRED_CHECKS,
    CheckName,
    CheckResult,
    CheckStatus,
    FinalStatus,
    FixProposal,
    FixReviewResult,
    FixStatus,
    ReviewDecision,
    TriageVerdict,
    ValidationOutcome,
    ValidationReport,
)


class FakeReview:
    def __init__(self, result=None, error=None, decisions=(), review_error=None):
        self.result, self.error = result, error
        self.decisions, self.review_error = list(decisions), review_error
        self.requests = []

    def run(self, ctx):
        if self.error:
            raise self.error
        return self.result

    def review_fix(self, request):
        self.requests.append(request)
        if self.review_error:
            raise self.review_error
        decision = self.decisions.pop(0) if self.decisions else ReviewDecision.ACCEPTED
        issues = ["use a bound parameter"] if decision is ReviewDecision.REJECTED else []
        return FixReviewResult(alert_number=request.alert_context.alert.number, attempt=request.attempt,
                               decision=decision, confidence=0.9, summary=f"review {decision.value}", issues=issues)


class FakeFix:
    def __init__(self, proposal, cannot_fix=False, error=None):
        self.proposal, self.cannot_fix, self.error = proposal, cannot_fix, error
        self.requests = []

    def run(self, request):
        self.requests.append(request)
        if self.error:
            raise self.error
        if self.cannot_fix:
            return FixProposal(alert_number=1, attempt=request.attempt, status=FixStatus.CANNOT_FIX,
                               cannot_fix_reason="needs routes.py")
        return self.proposal.model_copy(update={"attempt": request.attempt})


class FakeValidator:
    """Returns outcomes in order, e.g. [FAILED, PASSED]."""

    def __init__(self, *outcomes, undo_error=None):
        self.outcomes = list(outcomes)
        self.calls = 0
        self.undone, self.undo_error = [], undo_error

    def undo(self, ctx, sha):
        if self.undo_error:
            raise self.undo_error
        self.undone.append(sha)
        return "restored"

    def validate(self, ctx, triage, proposal):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        status = {ValidationOutcome.PASSED: CheckStatus.PASSED, ValidationOutcome.FAILED: CheckStatus.FAILED,
                  ValidationOutcome.ERROR: CheckStatus.ERROR}[outcome]
        checks = [CheckResult(name=n, status=CheckStatus.PASSED) for n in REQUIRED_CHECKS[:-1]]
        checks.append(CheckResult(name=CheckName.NO_NEW_ALERTS, status=status, details=f"attempt {proposal.attempt}"))
        return ValidationReport(alert_number=1, attempt=proposal.attempt, overall=outcome,
                                branch="autofix", commit_sha=f"c{ctx.alert.number}a{proposal.attempt}", checks=checks,
                                feedback_for_fix_agent="no_new_alerts failed" if status is CheckStatus.FAILED else "")


class FakePR:
    def __init__(self, error=False):
        self.error = error
        self.created = []

    def create_draft_pull(self, repo, head, base, title, body):
        if self.error:
            raise GitHubError("422", 422)
        self.created.append({"head": head, "base": base, "title": title, "body": body, "draft": True,
                             "html_url": "https://github.com/o/r/pull/5", "number": 5})
        return self.created[-1]

    def find_open_pull(self, repo, head, base):
        return next((p for p in self.created if p["head"] == head and p["base"] == base), None)

    def update_pull(self, repo, number, title, body):
        pr = next(p for p in self.created if p["number"] == number)
        pr.update(title=title, body=body)
        return pr

    def merge(self, *a, **kw):
        raise AssertionError("SecureFix must never merge")


def make(tmp_path, triage, fix, validator, pr=None, review=None):
    pr = pr or FakePR()
    orch = Orchestrator(review or FakeReview(triage), fix, validator, pr, tmp_path, max_attempts=3)
    return orch, pr


def test_happy_path_creates_draft_pr(tmp_path, alert_context, triage, fix_proposal):
    orch, pr = make(tmp_path, triage, FakeFix(fix_proposal), FakeValidator(ValidationOutcome.PASSED))
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.PR_CREATED
    assert record.pr.draft is True and record.pr.number == 5
    assert pr.created[0]["head"] == "autofix"
    assert pr.created[0]["base"] == "main"
    assert "never merges" in pr.created[0]["body"]
    saved = json.loads((tmp_path / alert_context.run_id / "alert-1.json").read_text())
    assert saved["final_status"] == "PR_CREATED"
    trace = (tmp_path / alert_context.run_id / "alert-1.trace.jsonl").read_text().splitlines()
    events = [json.loads(t) for t in trace]
    assert [e["event"] for e in events if e["event"] != "begin"] == [
        "start", "triage", "fix", "validate", "review", "pr", "finish"]
    assert [e["stage"] for e in events if e["event"] == "begin"] == ["triage", "fix", "validate", "review",
                                                                     "create_pr"]
    assert record.attempts[0].review.decision is ReviewDecision.ACCEPTED
    assert "Post-fix review" in pr.created[0]["body"]


def test_review_rejection_retries_with_feedback(tmp_path, alert_context, triage, fix_proposal):
    fix = FakeFix(fix_proposal)
    review = FakeReview(triage, decisions=[ReviewDecision.REJECTED, ReviewDecision.ACCEPTED])
    validator = FakeValidator(ValidationOutcome.PASSED, ValidationOutcome.PASSED)
    record = make(tmp_path, triage, fix, validator, review=review)[0].run(alert_context)
    assert record.final_status is FinalStatus.PR_CREATED and len(record.attempts) == 2
    assert "use a bound parameter" in fix.requests[1].previous_attempts[0].review_feedback
    assert "explanation" not in review.requests[0].model_dump_json()


def test_review_rejections_share_attempt_limit(tmp_path, alert_context, triage, fix_proposal):
    review = FakeReview(triage, decisions=[ReviewDecision.REJECTED] * 2)
    validator = FakeValidator(ValidationOutcome.FAILED, ValidationOutcome.PASSED, ValidationOutcome.PASSED)
    orch, pr = make(tmp_path, triage, FakeFix(fix_proposal), validator, review=review)
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.FAILED and len(record.attempts) == 3
    assert len(review.requests) == 2 and pr.created == []


def test_review_human_or_error_blocks_pr(tmp_path, alert_context, triage, fix_proposal):
    for review in (FakeReview(triage, decisions=[ReviewDecision.REQUIRES_HUMAN_REVIEW]),
                   FakeReview(triage, review_error=AgentError("down"))):
        orch, pr = make(tmp_path, triage, FakeFix(fix_proposal), FakeValidator(ValidationOutcome.PASSED),
                        review=review)
        record = orch.run(alert_context)
        assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW and pr.created == []
        assert len(record.attempts) == 1


def test_false_positive_stops_before_fix(tmp_path, alert_context, triage, fix_proposal):
    fp = triage.model_copy(update={"verdict": TriageVerdict.FALSE_POSITIVE, "false_positive_reason": "allow-list",
                                   "remediation_guidance": None})
    fix = FakeFix(fix_proposal)
    orch, _ = make(tmp_path, fp, fix, FakeValidator())
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.FALSE_POSITIVE
    assert fix.requests == []


def test_needs_human_review_stops_before_fix(tmp_path, alert_context, triage, fix_proposal):
    nhr = triage.model_copy(update={"verdict": TriageVerdict.NEEDS_HUMAN_REVIEW})
    fix = FakeFix(fix_proposal)
    record = make(tmp_path, nhr, fix, FakeValidator())[0].run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW
    assert fix.requests == []


def test_retry_with_feedback_then_pass(tmp_path, alert_context, triage, fix_proposal):
    fix = FakeFix(fix_proposal)
    validator = FakeValidator(ValidationOutcome.FAILED, ValidationOutcome.PASSED)
    record = make(tmp_path, triage, fix, validator)[0].run(alert_context)
    assert record.final_status is FinalStatus.PR_CREATED
    assert len(record.attempts) == 2
    second = fix.requests[1]
    assert second.attempt == 2
    assert second.previous_attempts[0].failed_checks[0].name is CheckName.NO_NEW_ALERTS


def test_three_failures_mark_failed(tmp_path, alert_context, triage, fix_proposal):
    fix = FakeFix(fix_proposal)
    validator = FakeValidator(*[ValidationOutcome.FAILED] * 3)
    orch, pr = make(tmp_path, triage, fix, validator)
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.FAILED
    assert validator.calls == 3 and len(fix.requests) == 3
    assert [a.fix_proposal.attempt for a in record.attempts] == [1, 2, 3]
    assert pr.created == [] and record.pr is None


def test_cannot_fix_marks_failed(tmp_path, alert_context, triage, fix_proposal):
    validator = FakeValidator()
    record = make(tmp_path, triage, FakeFix(fix_proposal, cannot_fix=True), validator)[0].run(alert_context)
    assert record.final_status is FinalStatus.FAILED
    assert "CANNOT_FIX" in record.status_reason
    assert validator.calls == 0


def test_validation_infra_error_goes_to_human_without_retry(tmp_path, alert_context, triage, fix_proposal):
    fix = FakeFix(fix_proposal)
    record = make(tmp_path, triage, fix, FakeValidator(ValidationOutcome.ERROR))[0].run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW
    assert len(fix.requests) == 1


def test_agent_errors_go_to_human(tmp_path, alert_context, triage, fix_proposal):
    review = FakeReview(error=AgentError("openai down"))
    record = make(tmp_path, triage, FakeFix(fix_proposal), FakeValidator(), review=review)[0].run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW

    fix = FakeFix(fix_proposal, error=AgentError("openai down"))
    record = make(tmp_path, triage, fix, FakeValidator())[0].run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW


def test_repair_rounds_are_traced(tmp_path, alert_context, triage, fix_proposal):
    from securefix.agents.base import call_with_repair

    class Review(FakeReview):
        def run(self, ctx):
            llm = type("L", (), {"complete_json": lambda *_: {}})()
            call_with_repair(llm, "s", "u", "m", lambda d: (_ for _ in ()).throw(ValueError("bad field")))
            return self.result

    fp = triage.model_copy(update={"verdict": TriageVerdict.NEEDS_HUMAN_REVIEW})
    make(tmp_path, fp, FakeFix(fix_proposal), FakeValidator(), review=Review(fp))[0].run(alert_context)
    events = [json.loads(t) for t in (tmp_path / alert_context.run_id / "alert-1.trace.jsonl").read_text()
              .splitlines()]
    assert [e["error"] for e in events if e["event"] == "repair"] == ["bad field"]


def test_pr_creation_error_goes_to_human(tmp_path, alert_context, triage, fix_proposal):
    orch, _ = make(tmp_path, triage, FakeFix(fix_proposal), FakeValidator(ValidationOutcome.PASSED),
                   pr=FakePR(error=True))
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW
    assert "PR creation failed" in record.status_reason
    assert orch.validator.undone == ["c1a1"]


def test_second_fix_joins_the_open_draft_pr(tmp_path, alert_context, triage, fix_proposal):
    validator = FakeValidator(ValidationOutcome.PASSED, ValidationOutcome.PASSED)
    orch, pr = make(tmp_path, triage, FakeFix(fix_proposal), validator)
    first = orch.run(alert_context)
    other = alert_context.model_copy(update={"alert": alert_context.alert.model_copy(update={"number": 2})})
    second = orch.run(other)
    assert first.pr.number == second.pr.number == 5 and len(pr.created) == 1
    body = pr.created[0]["body"]
    assert "# Alert #1:" in body and "# Alert #2:" in body
    assert "commit=c1a1" in body and "commit=c2a1" in body
    assert body.count("never merges") == 1
    assert pr.created[0]["title"] == "[SecureFix] Fix 2 CodeQL alerts"
    assert "added to the open draft PR" in second.status_reason and validator.undone == []


def test_unaccepted_attempts_are_undone(tmp_path, alert_context, triage, fix_proposal):
    review = FakeReview(triage, decisions=[ReviewDecision.REJECTED, ReviewDecision.ACCEPTED])
    validator = FakeValidator(ValidationOutcome.FAILED, ValidationOutcome.PASSED, ValidationOutcome.PASSED)
    make(tmp_path, triage, FakeFix(fix_proposal), validator, review=review)[0].run(alert_context)
    assert validator.undone == ["c1a1", "c1a2"]

    for review_kw, outcome in (({}, ValidationOutcome.ERROR),
                               ({"decisions": [ReviewDecision.REQUIRES_HUMAN_REVIEW]}, ValidationOutcome.PASSED),
                               ({"review_error": AgentError("down")}, ValidationOutcome.PASSED)):
        validator = FakeValidator(outcome)
        make(tmp_path, triage, FakeFix(fix_proposal), validator,
             review=FakeReview(triage, **review_kw))[0].run(alert_context)
        assert validator.undone == ["c1a1"]


def test_unexpected_exception_undoes_the_attempt(tmp_path, alert_context, triage, fix_proposal):
    validator = FakeValidator(ValidationOutcome.PASSED)
    review = FakeReview(triage, review_error=RuntimeError("boom"))
    with pytest.raises(RuntimeError):
        make(tmp_path, triage, FakeFix(fix_proposal), validator, review=review)[0].run(alert_context)
    assert validator.undone == ["c1a1"]


def test_failed_undo_stops_the_run(tmp_path, alert_context, triage, fix_proposal):
    fix = FakeFix(fix_proposal)
    validator = FakeValidator(ValidationOutcome.FAILED, undo_error=GitHubError("403", 403))
    orch, _ = make(tmp_path, triage, fix, validator)
    record = orch.run(alert_context)
    assert record.final_status is FinalStatus.NEEDS_HUMAN_REVIEW and len(fix.requests) == 1
    assert "autofix holds an unaccepted change" in record.status_reason == orch.stopped
