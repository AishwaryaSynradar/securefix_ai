"""Agent 1 - Review Agent: pre-fix triage of a CodeQL alert."""

from __future__ import annotations

from securefix.agents.base import call_with_repair, to_json
from securefix.llm import LLMClient, load_prompt
from securefix.schemas import AlertContext, TriageResult, TriageVerdict


class ReviewAgent:
    def __init__(self, llm: LLMClient, model: str, confidence_threshold: float = 0.7):
        self.llm = llm
        self.model = model
        self.confidence_threshold = confidence_threshold
        self.system_prompt, self.prompt_version = load_prompt("review_agent")

    def run(self, ctx: AlertContext) -> TriageResult:
        def build(data: dict) -> TriageResult:
            data.update(alert_number=ctx.alert.number, prompt_version=self.prompt_version, model=self.model)
            return TriageResult.model_validate(data)

        result, error = call_with_repair(self.llm, self.system_prompt, to_json(ctx), self.model, build)
        if result is None:
            return self._human_review(ctx, f"Review Agent output failed schema validation twice: {error}")
        return self._enforce_rules(ctx, result)

    def _enforce_rules(self, ctx: AlertContext, result: TriageResult) -> TriageResult:
        if result.verdict is TriageVerdict.NEEDS_HUMAN_REVIEW:
            return result

        if result.confidence < self.confidence_threshold:
            return _downgrade(
                result, f"confidence {result.confidence:.2f} below threshold {self.confidence_threshold:.2f}"
            )

        known = _known_lines(ctx)
        ungrounded = [e for e in result.evidence if e.line not in known.get(e.path, set())]
        if not result.evidence or ungrounded:
            cited = ", ".join(f"{e.path}:{e.line}" for e in ungrounded) or "none"
            return _downgrade(result, f"evidence not grounded in provided code (ungrounded: {cited})")

        if result.verdict is TriageVerdict.REAL_ISSUE:
            known_paths = set(known)
            outside = [f for f in result.remediation_guidance.allowed_files if f not in known_paths]
            if outside:
                return _downgrade(result, f"allowed_files outside the alert context: {outside}")

        return result

    def _human_review(self, ctx: AlertContext, reason: str) -> TriageResult:
        return TriageResult(
            alert_number=ctx.alert.number,
            verdict=TriageVerdict.NEEDS_HUMAN_REVIEW,
            confidence=0.0,
            vulnerability_summary=reason,
            prompt_version=self.prompt_version,
            model=self.model,
        )


def _downgrade(result: TriageResult, reason: str) -> TriageResult:
    return result.model_copy(
        update={
            "verdict": TriageVerdict.NEEDS_HUMAN_REVIEW,
            "vulnerability_summary": (
                f"{result.vulnerability_summary} [SecureFix: downgraded from {result.verdict.value}: {reason}]"
            ),
        }
    )


def _known_lines(ctx: AlertContext) -> dict[str, set[int]]:
    lines: dict[str, set[int]] = {}
    loc = ctx.alert.location
    lines.setdefault(loc.path, set()).update(range(loc.start_line, loc.end_line + 1))
    for snippet in ctx.code_context:
        lines.setdefault(snippet.path, set()).update(range(snippet.start_line, snippet.end_line + 1))
    for step in ctx.data_flow:
        lines.setdefault(step.path, set()).update(range(step.start_line, step.end_line + 1))
    return lines
