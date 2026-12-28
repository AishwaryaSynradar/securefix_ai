"""Agent 2 - Fix Agent: minimal secure change for a confirmed REAL_ISSUE."""

from __future__ import annotations

from securefix.agents.base import call_with_repair, to_json
from securefix.llm import LLMClient, load_prompt
from securefix.schemas import FixProposal, FixRequest, FixStatus


class FixAgent:
    def __init__(self, llm: LLMClient, model: str):
        self.llm = llm
        self.model = model
        self.system_prompt, self.prompt_version = load_prompt("fix_agent")

    def run(self, request: FixRequest) -> FixProposal:
        alert_number = request.alert_context.alert.number

        def build(data: dict) -> FixProposal:
            data.update(
                alert_number=alert_number,
                attempt=request.attempt,
                prompt_version=self.prompt_version,
                model=self.model,
            )
            proposal = FixProposal.model_validate(data)
            if proposal.status is FixStatus.FIX_PROPOSED and not proposal.unified_diff.endswith("\n"):
                proposal = proposal.model_copy(update={"unified_diff": proposal.unified_diff + "\n"})
            return proposal

        proposal, error = call_with_repair(self.llm, self.system_prompt, to_json(request), self.model, build)
        if proposal is None:
            return FixProposal(
                alert_number=alert_number,
                attempt=request.attempt,
                status=FixStatus.CANNOT_FIX,
                cannot_fix_reason=f"Fix Agent output failed schema validation twice: {error}",
                prompt_version=self.prompt_version,
                model=self.model,
            )
        return proposal
