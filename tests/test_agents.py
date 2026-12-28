import pytest

from securefix.agents import AgentError, FixAgent, ReviewAgent
from securefix.llm import InvalidModelOutput, LLMError
from securefix.schemas import FixStatus, TriageVerdict

from conftest import FakeLLM, llm_fix_output, llm_triage_output


# ---------------------------------------------------------------- Review Agent


def test_review_real_issue(alert_context):
    llm = FakeLLM(llm_triage_output())
    result = ReviewAgent(llm, "m-review").run(alert_context)
    assert result.verdict is TriageVerdict.REAL_ISSUE
    assert result.alert_number == 1
    assert result.prompt_version == "review-v0"
    assert result.model == "m-review"
    assert llm.calls[0]["model"] == "m-review"
    assert "py/sql-injection" in llm.calls[0]["user"]


def test_review_low_confidence_goes_to_human(alert_context):
    llm = FakeLLM(llm_triage_output(confidence=0.4))
    result = ReviewAgent(llm, "m", confidence_threshold=0.7).run(alert_context)
    assert result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW
    assert "below threshold" in result.vulnerability_summary


def test_review_ungrounded_evidence_goes_to_human(alert_context):
    out = llm_triage_output(evidence=[{"path": "app/other.py", "line": 999, "reason": "made up"}])
    result = ReviewAgent(FakeLLM(out), "m").run(alert_context)
    assert result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW
    assert "app/other.py:999" in result.vulnerability_summary


def test_review_allowed_files_outside_context_goes_to_human(alert_context):
    out = llm_triage_output(
        remediation_guidance={"strategy": "x", "allowed_files": ["setup.py"], "constraints": []}
    )
    result = ReviewAgent(FakeLLM(out), "m").run(alert_context)
    assert result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW


def test_review_false_positive(alert_context):
    out = llm_triage_output(
        verdict="FALSE_POSITIVE",
        false_positive_reason="value is validated by strict allow-list",
        remediation_guidance=None,
    )
    result = ReviewAgent(FakeLLM(out), "m").run(alert_context)
    assert result.verdict is TriageVerdict.FALSE_POSITIVE


def test_review_repairs_invalid_output_once(alert_context):
    bad = llm_triage_output(remediation_guidance=None)  # REAL_ISSUE without guidance
    llm = FakeLLM(bad, llm_triage_output())
    result = ReviewAgent(llm, "m").run(alert_context)
    assert result.verdict is TriageVerdict.REAL_ISSUE
    assert "rejected by schema validation" in llm.calls[1]["user"]


def test_review_invalid_twice_goes_to_human(alert_context):
    llm = FakeLLM(InvalidModelOutput("not json"), {"verdict": "MAYBE"})
    result = ReviewAgent(llm, "m").run(alert_context)
    assert result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW
    assert result.confidence == 0.0


def test_review_llm_unreachable_raises(alert_context):
    with pytest.raises(AgentError):
        ReviewAgent(FakeLLM(LLMError("timeout")), "m").run(alert_context)


def test_review_never_sees_fix_fields(alert_context):
    llm = FakeLLM(llm_triage_output())
    ReviewAgent(llm, "m").run(alert_context)
    assert "unified_diff" not in llm.calls[0]["user"]


# ---------------------------------------------------------------- Fix Agent


def test_fix_proposed(fix_request):
    llm = FakeLLM(llm_fix_output())
    proposal = FixAgent(llm, "m-fix").run(fix_request)
    assert proposal.status is FixStatus.FIX_PROPOSED
    assert proposal.alert_number == 1
    assert proposal.attempt == 1
    assert proposal.prompt_version == "fix-v0"
    assert proposal.unified_diff.endswith("\n")
    assert "remediation_guidance" in llm.calls[0]["user"]


def test_fix_retry_receives_previous_feedback(fix_request, fix_proposal):
    from securefix.schemas import FailedCheck, PreviousAttempt

    req = fix_request.model_copy(
        update={
            "attempt": 2,
            "previous_attempts": [
                PreviousAttempt(
                    attempt=1,
                    unified_diff=fix_proposal.unified_diff,
                    failed_checks=[FailedCheck(name="tests", details="test_user_found failed")],
                )
            ],
        }
    )
    llm = FakeLLM(llm_fix_output())
    proposal = FixAgent(llm, "m").run(req)
    assert proposal.attempt == 2
    assert "test_user_found failed" in llm.calls[0]["user"]


def test_fix_cannot_fix(fix_request):
    out = llm_fix_output(
        status="CANNOT_FIX", files_changed=[], unified_diff="", explanation=None,
        cannot_fix_reason="needs changes in routes.py",
    )
    proposal = FixAgent(FakeLLM(out), "m").run(fix_request)
    assert proposal.status is FixStatus.CANNOT_FIX


def test_fix_invalid_twice_becomes_cannot_fix(fix_request):
    proposal = FixAgent(FakeLLM({"status": "DONE"}, {"status": "DONE"}), "m").run(fix_request)
    assert proposal.status is FixStatus.CANNOT_FIX
    assert "schema validation" in proposal.cannot_fix_reason


def test_fix_llm_unreachable_raises(fix_request):
    with pytest.raises(AgentError):
        FixAgent(FakeLLM(LLMError("429")), "m").run(fix_request)
