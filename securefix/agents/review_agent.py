"""Review Agent: pre-fix triage of a CodeQL alert and independent post-fix review."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Shared "call model + validate + one repair" helper and JSON serializer.
from securefix.agents.base import call_with_repair, numbered, with_numbered_code
# LLM interface and prompt loader.
from securefix.llm import LLMClient, load_prompt
# Contracts this agent reads and writes.
from securefix.schemas import (
    AlertContext,  # input for triage
    CheckName,  # check names
    CheckStatus,  # check status values
    FixReviewRequest,  # input for the post-fix review
    FixReviewResult,  # output of the post-fix review
    ReviewDecision,  # ACCEPTED / REJECTED / REQUIRES_HUMAN_REVIEW
    ReviewReasoning,  # explanations behind an acceptance
    TriageResult,  # output of triage
    TriageVerdict,  # triage verdicts
    ValidationOutcome,  # overall validation result
)
# Diff parser, to see exactly which lines changed.
from securefix.validation.policy import DiffError, diff_text, parse_unified_diff, reconstruct
# The same rule validation uses to decide a full pass.
from securefix.validation.runner import compute_overall

# Checks an accepted fix must rely on.
ACCEPT_CHECKS = {CheckName.TESTS, CheckName.ALERT_RESOLVED, CheckName.NO_NEW_ALERTS}


# Decides REAL_ISSUE / FALSE_POSITIVE / NEEDS_HUMAN_REVIEW before any fix is written.
class ReviewAgent:
    # Set up the agent with an LLM client, a model name and a confidence threshold.
    def __init__(self, llm: LLMClient, model: str, confidence_threshold: float = 0.7):
        # LLM used for triage (real OpenAI or a test fake).
        self.llm = llm
        # Model name, recorded in every result.
        self.model = model
        # Results below this confidence go to human review.
        self.confidence_threshold = confidence_threshold
        # Load the system prompt and its version from securefix/prompts/review_agent.md.
        self.system_prompt, self.prompt_version = load_prompt("review_agent")
        # Separate prompt for the post-fix review.
        self.review_prompt, self.review_version = load_prompt("fix_review")

    # Triage one alert and return a TriageResult (never raises for bad model output).
    def run(self, ctx: AlertContext) -> TriageResult:
        if not any(s.content.strip() for s in ctx.code_context):
            return self._human_review(ctx, "insufficient context: no code available for triage")

        # Turn the raw model JSON into a validated TriageResult.
        def build(data: dict) -> TriageResult:
            # Fill fields the model must not decide: alert number, prompt version, model.
            data.update(alert_number=ctx.alert.number, prompt_version=self.prompt_version, model=self.model)
            # Validate against the contract (raises if invalid, which triggers a repair round).
            result = TriageResult.model_validate(data)
            required = {"vulnerability_summary": result.vulnerability_summary}
            if result.verdict is TriageVerdict.REAL_ISSUE:
                required["exploit_scenario"] = result.exploit_scenario
                required["remediation_guidance.strategy"] = result.remediation_guidance.strategy
                if ctx.data_flow:
                    required.update(source=result.source, sink=result.sink)
            blank = [k for k, v in required.items() if not v.strip()]
            if blank:
                raise ValueError(f"these fields must not be empty: {blank}")
            return result

        # Ask the model with the AlertContext and numbered code; allows one repair round.
        result, error = call_with_repair(self.llm, self.system_prompt, with_numbered_code(ctx, ctx), self.model,
                                         build)
        # Still invalid after the repair round.
        if result is None:
            # Safe fallback: a human decides.
            return self._human_review(ctx, f"Review Agent output failed schema validation twice: {error}")
        # Apply the code-enforced safety rules on top of the model's answer.
        return self._enforce_rules(ctx, result)

    # Rules that do not depend on the model following its prompt.
    def _enforce_rules(self, ctx: AlertContext, result: TriageResult) -> TriageResult:
        # Already the safest verdict; nothing to check.
        if result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW:
            # Return unchanged.
            return result

        # Low confidence is never allowed to decide on its own.
        if result.confidence < self.confidence_threshold:
            # Downgrade with the reason recorded.
            return _downgrade(
                # Explain which threshold was missed.
                result, f"confidence {result.confidence:.2f} below threshold {self.confidence_threshold:.2f}"
            )

        # Lines the model was actually shown, per file.
        known = _known_lines(ctx)
        # Evidence that points to lines the model never saw (possible hallucination).
        ungrounded = [e for e in result.evidence if e.line not in known.get(e.path, set())]
        # A decision without evidence, or with made-up evidence, is not trusted.
        if not result.evidence or ungrounded:
            # List the bad citations for the record.
            cited = ", ".join(f"{e.path}:{e.line}" for e in ungrounded) or "none"
            # Downgrade with the reason recorded.
            return _downgrade(result, f"evidence not grounded in provided code (ungrounded: {cited})")

        # Extra check for alerts that will go to the Fix Agent.
        if result.verdict is TriageVerdict.REAL_ISSUE:
            # Files present in the alert context.
            known_paths = set(known)
            # Allowed files the model invented or that were not part of the context.
            outside = [f for f in result.remediation_guidance.allowed_files if f not in known_paths]
            # The Fix Agent must only touch files we actually looked at.
            if outside:
                # Downgrade with the reason recorded.
                return _downgrade(result, f"allowed_files outside the alert context: {outside}")

        # All rules passed; keep the model's verdict.
        return result

    # Build a NEEDS_HUMAN_REVIEW result when the model output is unusable.
    def _human_review(self, ctx: AlertContext, reason: str) -> TriageResult:
        # Minimal valid TriageResult.
        return TriageResult(
            # Alert this result belongs to.
            alert_number=ctx.alert.number,
            # Safest verdict.
            verdict=TriageVerdict.NEEDS_HUMAN_REVIEW,
            # No confidence in an invalid answer.
            confidence=0.0,
            # Explain why for the audit record.
            vulnerability_summary=reason,
            # Prompt version used.
            prompt_version=self.prompt_version,
            # Model used.
            model=self.model,
        )


    # Independently judge a validated fix from its code change and validation evidence.
    def review_fix(self, request: FixReviewRequest) -> FixReviewResult:
        # Original context and validation report.
        ctx, report = request.alert_context, request.validation_report
        # Fields decided by code on every output.
        meta = {"alert_number": ctx.alert.number, "attempt": request.attempt,
                "prompt_version": self.review_version, "model": self.model}

        # Build a human-review result when the model output is unusable or not needed.
        def human(reason: str) -> FixReviewResult:
            # Minimal valid result.
            return FixReviewResult(**meta, decision=ReviewDecision.REQUIRES_HUMAN_REVIEW, confidence=0.0,
                                   summary=reason)

        # No code to compare against.
        if not any(s.content.strip() for s in ctx.code_context):
            # Stop before calling the model.
            return human("insufficient context: no original code available for review")
        # The evidence must belong to this alert and attempt.
        if (report.alert_number, report.attempt) != (ctx.alert.number, request.attempt):
            # Stop before calling the model.
            return human("validation report does not belong to this attempt")
        # Recompute the outcome so a mislabeled report cannot be accepted.
        python_changed = any(f.endswith(".py") for f in request.files_changed)
        # Only a full pass can be reviewed.
        if any(o is not ValidationOutcome.PASSED
               for o in (report.overall, compute_overall(report.checks, python_changed))):
            # Stop before calling the model.
            return human("validation did not fully pass, so the fix cannot be reviewed")
        # Read the actual changes and rebuild the modified code.
        try:
            changes = parse_unified_diff(request.unified_diff)
            modified = reconstruct(ctx.code_context, request.unified_diff)
        except DiffError as exc:
            return human(f"diff could not be applied to the original code: {exc}")
        if sorted(request.files_changed) != sorted(c.path for c in changes):
            return human("files_changed does not match the diff")

        # Texts a quote may come from, per file.
        hunks = diff_text(request.unified_diff)
        changed = {c.path: [line for line in c.removed + c.added if line.strip()] for c in changes}

        def locate(path: str, code: str) -> str | None:
            quote = code.strip()
            if not quote:
                return None
            originals = [s.content for s in ctx.code_context if s.path == path]
            updated = [s.content for s in modified if s.path == path]
            in_old = any(quote in t for t in originals)
            in_new = any(quote in t for t in updated)
            if in_new and not in_old:
                return "modified"
            if in_old and in_new:
                return "original"
            if any(quote in t for t in hunks.get(path, [])):
                return "diff"
            return "original" if in_old else "modified" if in_new else None

        def from_change(path: str, code: str) -> bool:
            # At least eight non-space characters from a line the diff removed or added.
            parts = [q.strip() for q in code.split("\n") if len("".join(q.split())) >= 8]
            return any(q in line for q in parts for line in changed.get(path, []))

        passed = {c.name for c in report.checks if c.status is CheckStatus.PASSED}

        # Why this decision is not acceptable, or "".
        def weakness(r: FixReviewResult) -> str:
            if not r.code_evidence or not r.validation_evidence:
                return "decision lacks code or validation evidence"
            invented = [e.code for e in r.code_evidence if e.source is None]
            if invented:
                return f"quoted code not found in the original, modified code or diff: {invented}"
            unproven = [c.value for c in r.validation_evidence if c not in passed]
            if unproven:
                return f"cited checks did not pass: {unproven}"
            if any(not e.reason.strip() for e in r.code_evidence):
                return "code evidence has no reason"
            if r.decision is ReviewDecision.REJECTED:
                if not any(len(i.split()) >= 4 for i in r.issues):
                    return "REJECTED needs an issue that explains what is wrong"
                return ""
            if r.issues:
                return "ACCEPTED while issues were listed"
            missing = sorted(c.value for c in ACCEPT_CHECKS - set(r.validation_evidence))
            if missing:
                return f"ACCEPTED must cite validation evidence: {missing}"
            if not any(from_change(e.path, e.code) for e in r.code_evidence):
                return "ACCEPTED needs a meaningful code quote from a changed line"
            given = r.reasoning.model_dump() if r.reasoning else {}
            blank = [k for k in ReviewReasoning.model_fields if not given.get(k, "").strip()]
            return f"ACCEPTED needs reasoning for: {blank}" if blank else ""

        tried = []

        def build(data: dict) -> FixReviewResult:
            result = FixReviewResult.model_validate({**data, **meta})
            evidence = [e.model_copy(update={"source": locate(e.path, e.code)}) for e in result.code_evidence]
            result = result.model_copy(update={"code_evidence": evidence})
            tried.append(result)
            # Give one chance to fix incomplete evidence before downgrading.
            if (len(tried) == 1 and result.decision is not ReviewDecision.REQUIRES_HUMAN_REVIEW
                    and result.confidence >= self.confidence_threshold and (problem := weakness(result))):
                raise ValueError(problem)
            return result

        user = with_numbered_code(request, ctx, modified_code=numbered(modified))
        result, error = call_with_repair(self.llm, self.review_prompt, user, self.model, build)
        if result is None:
            return human(f"Review Agent output failed schema validation twice: {error}")
        if result.decision is ReviewDecision.REQUIRES_HUMAN_REVIEW:
            return result
        if result.confidence < self.confidence_threshold:
            reason = f"confidence {result.confidence:.2f} below threshold {self.confidence_threshold:.2f}"
        else:
            reason = weakness(result)
        if not reason:
            return result
        # Keep the model's text but change the decision.
        return result.model_copy(update={
            "decision": ReviewDecision.REQUIRES_HUMAN_REVIEW,
            "summary": f"{result.summary} [SecureFix: downgraded from {result.decision.value}: {reason}]",
        })


# Change a verdict to NEEDS_HUMAN_REVIEW and record why.
def _downgrade(result: TriageResult, reason: str) -> TriageResult:
    # Copy the result with two fields changed (everything else is kept for traceability).
    return result.model_copy(
        # Fields to change.
        update={
            # Safest verdict.
            "verdict": TriageVerdict.NEEDS_HUMAN_REVIEW,
            # Keep the model's summary and append the original verdict and the reason.
            "vulnerability_summary": (
                # Example: "... [SecureFix: downgraded from REAL_ISSUE: confidence 0.40 below threshold 0.70]"
                f"{result.vulnerability_summary} [SecureFix: downgraded from {result.verdict.value}: {reason}]"
            ),
        }
    )


# Collect every (file, line) the model was shown: alert location, code snippets and data-flow steps.
def _known_lines(ctx: AlertContext) -> dict[str, set[int]]:
    # Map of file path -> set of line numbers.
    lines: dict[str, set[int]] = {}
    # Primary alert location.
    loc = ctx.alert.location
    # Add the alert's lines.
    lines.setdefault(loc.path, set()).update(range(loc.start_line, loc.end_line + 1))
    # Every code window sent to the model.
    for snippet in ctx.code_context:
        # Add the window's lines.
        lines.setdefault(snippet.path, set()).update(range(snippet.start_line, snippet.end_line + 1))
    # Every data-flow step sent to the model.
    for step in ctx.data_flow:
        # Add the step's lines.
        lines.setdefault(step.path, set()).update(range(step.start_line, step.end_line + 1))
    # Return the collected lines.
    return lines
