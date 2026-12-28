"""Agent 2 - Fix Agent: minimal secure change for a confirmed REAL_ISSUE."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Shared "call model + validate + one repair" helper and JSON serializer.
from securefix.agents.base import call_with_repair, to_json
# LLM interface and prompt loader.
from securefix.llm import LLMClient, load_prompt
# Contracts this agent reads and writes.
from securefix.schemas import FixProposal, FixRequest, FixStatus


# Produces a minimal unified diff (or CANNOT_FIX) for an alert the Review Agent confirmed.
class FixAgent:
    # Set up the agent with an LLM client and a model name.
    def __init__(self, llm: LLMClient, model: str):
        # LLM used for fixes (real OpenAI or a test fake).
        self.llm = llm
        # Model name, recorded in every proposal.
        self.model = model
        # Load the system prompt and its version from securefix/prompts/fix_agent.md.
        self.system_prompt, self.prompt_version = load_prompt("fix_agent")

    # Produce one FixProposal for the request (never raises for bad model output).
    def run(self, request: FixRequest) -> FixProposal:
        # Alert number, used in every output.
        alert_number = request.alert_context.alert.number

        # Turn the raw model JSON into a validated FixProposal.
        def build(data: dict) -> FixProposal:
            # Fill fields the model must not decide.
            data.update(
                # Alert being fixed.
                alert_number=alert_number,
                # Attempt number from the orchestrator.
                attempt=request.attempt,
                # Prompt version used.
                prompt_version=self.prompt_version,
                # Model used.
                model=self.model,
            )
            # Validate against the contract (raises if invalid, which triggers a repair round).
            proposal = FixProposal.model_validate(data)
            # `git apply` needs the diff to end with a newline.
            if proposal.status is FixStatus.FIX_PROPOSED and not proposal.unified_diff.endswith("\n"):
                # Add the missing newline.
                proposal = proposal.model_copy(update={"unified_diff": proposal.unified_diff + "\n"})
            # Return the validated proposal.
            return proposal

        # Ask the model with the FixRequest as JSON; allows one repair round.
        proposal, error = call_with_repair(self.llm, self.system_prompt, to_json(request), self.model, build)
        # Still invalid after the repair round.
        if proposal is None:
            # Safe fallback: no code change, the orchestrator marks the alert FAILED.
            return FixProposal(
                # Alert being fixed.
                alert_number=alert_number,
                # Attempt number.
                attempt=request.attempt,
                # No usable fix.
                status=FixStatus.CANNOT_FIX,
                # Record the validation error.
                cannot_fix_reason=f"Fix Agent output failed schema validation twice: {error}",
                # Prompt version used.
                prompt_version=self.prompt_version,
                # Model used.
                model=self.model,
            )
        # Return the valid proposal; deterministic validation decides if it is good.
        return proposal
