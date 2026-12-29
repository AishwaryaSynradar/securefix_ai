
import json
from types import SimpleNamespace

import pytest

from securefix.agents import AgentError, FixAgent, ReviewAgent
from securefix.agents.fix_agent import Edit, build_diff
from securefix.llm import InvalidModelOutput, LLMError, OpenAIJSONClient
from securefix.schemas import CodeSnippet, FixReviewRequest, FixStatus, ReviewDecision, TriageVerdict
from securefix.validation.policy import parse_unified_diff

from conftest import NEW_SQL, OLD_SQL, FakeLLM, edit, llm_fix_output, llm_review_output, llm_triage_output, load_example


# ---------------------------------------------------------------- Review Agent


def test_review_real_issue(alert_context):
    llm = FakeLLM(llm_triage_output())
    result = ReviewAgent(llm, "m-review").run(alert_context)
    assert result.verdict is TriageVerdict.REAL_ISSUE
    assert result.alert_number == 1
    assert result.prompt_version == "review-v2"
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


def test_fix_proposed(fix_request, fix_proposal):
    llm = FakeLLM(llm_fix_output())
    proposal = FixAgent(llm, "m-fix").run(fix_request)
    assert proposal.status is FixStatus.FIX_PROPOSED
    assert proposal.alert_number == 1
    assert proposal.attempt == 1
    assert proposal.prompt_version == "fix-v2"
    assert proposal.unified_diff == fix_proposal.unified_diff
    assert proposal.files_changed == ["app/db.py"]
    sent = json.loads(llm.calls[0]["user"])
    assert sent["numbered_code"][0]["lines"].startswith("17: def find_user")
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
    req.previous_attempts[0].unified_diff = "--- a/app/db.py\n+++ b/app/db.py\n@@ -18,1 +18,1 @@\n-a\n+b\n"
    llm = FakeLLM(llm_fix_output())
    proposal = FixAgent(llm, "m").run(req)
    assert proposal.attempt == 2
    assert "test_user_found failed" in llm.calls[0]["user"]


def test_fix_cannot_fix(fix_request):
    out = llm_fix_output(
        status="CANNOT_FIX", edits=[], explanation=None,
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


@pytest.mark.parametrize("bad, reason", [
    ([edit("    made_up_code()", "    pass", 18)], "not found"),
    ([edit(OLD_SQL, NEW_SQL, path="app/routes.py")], "allowed_files"),
    ([edit(OLD_SQL, OLD_SQL)], "does not change"),
    ([edit(OLD_SQL, NEW_SQL), edit(OLD_SQL.splitlines()[0], "    x = 1")], "overlap"),
])
def test_fix_rejects_bad_edits(fix_request, bad, reason):
    out = llm_fix_output(edits=bad)
    llm = FakeLLM(out, out)
    proposal = FixAgent(llm, "m").run(fix_request)
    assert proposal.status is FixStatus.CANNOT_FIX and reason in proposal.cannot_fix_reason
    assert "Rejected answer: {" in llm.calls[1]["user"]


def test_fix_repairs_hallucinated_edit(fix_request):
    llm = FakeLLM(llm_fix_output(edits=[edit("nope", "x")]), llm_fix_output())
    assert FixAgent(llm, "m").run(fix_request).status is FixStatus.FIX_PROPOSED


def test_fix_rejects_repeated_diff(fix_request, fix_proposal):
    from securefix.schemas import PreviousAttempt

    req = fix_request.model_copy(update={"attempt": 2, "previous_attempts": [
        PreviousAttempt(attempt=1, unified_diff=fix_proposal.unified_diff)]})
    proposal = FixAgent(FakeLLM(llm_fix_output(), llm_fix_output()), "m").run(req)
    assert proposal.status is FixStatus.CANNOT_FIX and "repeats" in proposal.cannot_fix_reason


def test_fix_without_context_skips_model(fix_request):
    req = fix_request.model_copy(update={"alert_context": fix_request.alert_context.model_copy(
        update={"code_context": []})})
    llm = FakeLLM()
    proposal = FixAgent(llm, "m").run(req)
    assert "insufficient context" in proposal.cannot_fix_reason and llm.calls == []


def test_build_diff_handles_offsets_and_ambiguity(alert_context):
    lines = [f"line{i}" for i in range(1, 21)] + ["dup", "dup"]
    ctx = alert_context.model_copy(update={"code_context": [
        CodeSnippet(path="a.py", start_line=1, end_line=22, content="\n".join(lines) + "\n"),
        CodeSnippet(path="a.py", start_line=50, end_line=52, content="x\ny\nz\n")]})
    _, diff = build_diff(ctx, [Edit(**edit("line2", "a\nb", path="a.py")),
                               Edit(**edit("y", "", path="a.py"))], ["a.py"])
    assert "@@ -1,5 +1,6 @@" in diff and "@@ -50,3 +51,2 @@" in diff
    assert parse_unified_diff(diff)[0].removed == ["line2", "y"]
    with pytest.raises(ValueError, match="more than once"):
        build_diff(ctx, [Edit(**edit("dup", "new", path="a.py"))], ["a.py"])
    build_diff(ctx, [Edit(**edit("dup", "new", 22, path="a.py"))], ["a.py"])


# ------------------------------------------------------------- Post-fix review


@pytest.fixture()
def review_request() -> FixReviewRequest:
    return FixReviewRequest.model_validate(load_example("fix_review_request"))


def test_post_fix_accepts(review_request):
    llm = FakeLLM(llm_review_output())
    result = ReviewAgent(llm, "m").review_fix(review_request)
    assert result.decision is ReviewDecision.ACCEPTED and result.prompt_version == "fix-review-v2"
    assert "fix-review-v2" in llm.calls[0]["system"] and '"unified_diff"' in llm.calls[0]["user"]


def test_post_fix_rejects(review_request):
    out = llm_review_output(decision="REJECTED", issues=["bind the parameter instead of formatting it"])
    assert ReviewAgent(FakeLLM(out), "m").review_fix(review_request).decision is ReviewDecision.REJECTED


@pytest.mark.parametrize("override, reason", [
    ({"confidence": 0.2}, "below threshold"),
    ({"code_evidence": []}, "lacks"),
    ({"validation_evidence": []}, "lacks"),
    ({"code_evidence": [{"path": "app/db.py", "code": "safe_query(x)", "reason": "r"}]}, "not found"),
    ({"issues": ["minor"]}, "issues"),
    ({"code_evidence": [{"path": "app/db.py", "code": "e", "reason": "r"}]}, "changed line"),
    ({"code_evidence": [{"path": "app/db.py", "code": "def find_user(conn, name):", "reason": "r"}]}, "changed line"),
    ({"code_evidence": [{"path": "app/db.py", "code": "conn.execute(query, (name,))", "reason": " "}]}, "no reason"),
    ({"validation_evidence": ["policy"]}, "must cite"),
    ({"reasoning": None}, "reasoning"),
    ({"reasoning": {"vulnerability": "x"}}, "reasoning"),
    ({"decision": "REJECTED", "issues": ["fix it"]}, "explains"),
])
def test_post_fix_downgrades_weak_reviews(review_request, override, reason):
    out = llm_review_output(**override)
    result = ReviewAgent(FakeLLM(out, out), "m").review_fix(review_request)
    assert result.decision is ReviewDecision.REQUIRES_HUMAN_REVIEW and reason in result.summary


def test_post_fix_repairs_weak_acceptance(review_request):
    llm = FakeLLM(llm_review_output(reasoning=None), llm_review_output())
    assert ReviewAgent(llm, "m").review_fix(review_request).decision is ReviewDecision.ACCEPTED
    assert json.loads(llm.calls[0]["user"])["modified_code"][0]["path"] == "app/db.py"


def test_post_fix_traces_quotes(review_request):
    def ev(code):
        return {"path": "app/db.py", "code": code, "reason": "r", "source": "diff"}
    out = llm_review_output(code_evidence=[ev("conn.execute(query, (name,))"), ev("row = conn.execute(query)"),
                                           ev("def find_user(conn, name):")])
    result = ReviewAgent(FakeLLM(out), "m").review_fix(review_request)
    assert [e.source for e in result.code_evidence] == ["modified", "diff", "original"]


def test_post_fix_rejects_unpassed_evidence(review_request, monkeypatch):
    from securefix.agents import review_agent
    from securefix.schemas import CheckStatus, ValidationOutcome
    monkeypatch.setattr(review_agent, "compute_overall", lambda *a: ValidationOutcome.PASSED)
    report = review_request.validation_report.model_copy(deep=True)
    report.checks[3].status = CheckStatus.SKIPPED
    req = review_request.model_copy(update={"validation_report": report})
    out = llm_review_output(validation_evidence=["ruff"])
    assert "did not pass" in ReviewAgent(FakeLLM(out, out), "m").review_fix(req).summary


def test_post_fix_passes_through_model_human_review(review_request):
    out = llm_review_output(decision="REQUIRES_HUMAN_REVIEW", code_evidence=[], validation_evidence=[])
    assert ReviewAgent(FakeLLM(out), "m").review_fix(review_request).decision is ReviewDecision.REQUIRES_HUMAN_REVIEW


def test_review_without_code_skips_model(alert_context):
    llm = FakeLLM()
    result = ReviewAgent(llm, "m").run(alert_context.model_copy(update={"code_context": []}))
    assert result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW and llm.calls == []


def test_review_requires_explanation(alert_context):
    bad = llm_triage_output(sink="")
    llm = FakeLLM(bad, bad)
    assert "sink" in ReviewAgent(llm, "m").run(alert_context).vulnerability_summary
    assert "numbered_code" in json.loads(llm.calls[0]["user"])


def test_fix_input_has_limits_and_review_feedback(fix_request):
    from securefix.schemas import PreviousAttempt
    req = fix_request.model_copy(update={"attempt": 2, "previous_attempts": [
        PreviousAttempt(attempt=1, unified_diff="x", review_feedback="filter is bypassable")]})
    llm = FakeLLM(llm_fix_output())
    FixAgent(llm, "m", max_files=2, max_changed_lines=40).run(req)
    sent = json.loads(llm.calls[0]["user"])
    assert sent["previous_attempts"][0]["review_feedback"] == "filter is bypassable"
    assert sent["policy_limits"] == {"max_files_changed": 2, "max_changed_lines": 40}


@pytest.mark.parametrize("override", [
    {"explanation": {"root_cause": "", "change_summary": "a", "why_secure": "b", "functional_impact": "c"}},
    {"status": "CANNOT_FIX", "cannot_fix_reason": "  ", "edits": []},
    {"status": "CANNOT_FIX", "cannot_fix_reason": "needs routes.py"},
])
def test_fix_rejects_inconsistent_output(fix_request, override):
    out = llm_fix_output(**override)
    assert "schema validation" in FixAgent(FakeLLM(out, out), "m").run(fix_request).cannot_fix_reason


def test_fix_rejects_cancelling_edits(fix_request, monkeypatch):
    from securefix.agents import fix_agent
    monkeypatch.setattr(fix_agent.difflib.SequenceMatcher, "get_grouped_opcodes", lambda self, n: iter(()))
    out = llm_fix_output()
    assert "cancel" in FixAgent(FakeLLM(out, out), "m").run(fix_request).cannot_fix_reason


def test_post_fix_guards_before_model(review_request):
    report = review_request.validation_report.model_copy(deep=True)
    report.checks.pop()
    no_code = review_request.alert_context.model_copy(update={"code_context": []})
    for update in ({"validation_report": report}, {"attempt": 2}, {"alert_context": no_code},
                   {"unified_diff": "garbage"}, {"files_changed": ["app/routes.py"]}):
        llm = FakeLLM()
        result = ReviewAgent(llm, "m").review_fix(review_request.model_copy(update=update))
        assert result.decision is ReviewDecision.REQUIRES_HUMAN_REVIEW and llm.calls == []


def test_post_fix_invalid_twice(review_request):
    bad = llm_review_output(decision="REJECTED", issues=[])
    result = ReviewAgent(FakeLLM(bad, bad), "m").review_fix(review_request)
    assert result.decision is ReviewDecision.REQUIRES_HUMAN_REVIEW and result.confidence == 0.0


# ------------------------------------------------------------------------ LLM


@pytest.mark.parametrize("choices, error", [
    ([], InvalidModelOutput),
    ([SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content=None, refusal="no"))], LLMError),
    ([SimpleNamespace(finish_reason="length", message=SimpleNamespace(content="{", refusal=None))],
     InvalidModelOutput),
    ([SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content=None, refusal=None))],
     InvalidModelOutput),
])
def test_llm_handles_unusable_responses(choices, error):
    client = OpenAIJSONClient.__new__(OpenAIJSONClient)
    completions = SimpleNamespace(create=lambda **kw: SimpleNamespace(choices=choices))
    client._client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    with pytest.raises(error):
        client.complete_json("s", "u", "m")


def test_prompt_without_version_is_refused(tmp_path, monkeypatch):
    from securefix import llm

    (tmp_path / "bare.md").write_text("no marker")
    monkeypatch.setattr(llm.resources, "files", lambda _: tmp_path)
    with pytest.raises(LLMError, match="prompt_version"):
        llm.load_prompt("bare")
