"""Agent 1 - Review Agent: pre-fix triage of a CodeQL alert."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Shared "call model + validate + one repair" helper and JSON serializer.
from securefix.agents.base import call_with_repair, to_json
# LLM interface and prompt loader.
from securefix.llm import LLMClient, load_prompt
# Contracts this agent reads and writes.
from securefix.schemas import AlertContext, TriageResult, TriageVerdict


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

    # Triage one alert and return a TriageResult (never raises for bad model output).
    def run(self, ctx: AlertContext) -> TriageResult:
        # Turn the raw model JSON into a validated TriageResult.
        def build(data: dict) -> TriageResult:
            # Fill fields the model must not decide: alert number, prompt version, model.
            data.update(alert_number=ctx.alert.number, prompt_version=self.prompt_version, model=self.model)
            # Validate against the contract (raises if invalid, which triggers a repair round).
            return TriageResult.model_validate(data)

        # Ask the model with the AlertContext as JSON; allows one repair round.
        result, error = call_with_repair(self.llm, self.system_prompt, to_json(ctx), self.model, build)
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
