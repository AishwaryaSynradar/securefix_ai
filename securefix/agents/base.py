"""Shared call-and-validate loop for both agents."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Turn contracts into JSON text for the prompt.
import json
# Type of the "build" function passed in by each agent.
from collections.abc import Callable
# Generic type for "whatever contract the agent builds".
from typing import TypeVar

# Raised by Pydantic when the model output does not match a contract.
from pydantic import ValidationError

# LLM interface and its error types.
from securefix.llm import InvalidModelOutput, LLMClient, LLMError

# Placeholder for the contract type returned by `build` (TriageResult or FixProposal).
T = TypeVar("T")


# Raised when an agent cannot run at all (LLM unreachable).
class AgentError(RuntimeError):
    """The agent could not run (LLM unreachable). Routed to NEEDS_HUMAN_REVIEW, not retried."""


# Call the model and validate its answer, with one repair round on invalid output.
def call_with_repair(
    llm: LLMClient,  # real OpenAI client or a test fake
    system: str,  # agent system prompt
    user: str,  # JSON input for the agent
    model: str,  # model name
    build: Callable[[dict], T],  # turns the raw JSON into a validated contract (raises if invalid)
) -> tuple[T | None, str]:
    """Call the model, validate with `build`, and allow one repair round.

    Returns (result, "") on success or (None, error) when the output is still invalid.
    Raises AgentError when the model cannot be reached.
    """
    # First attempt uses the original input.
    prompt = user
    # Last validation error (empty until something fails).
    error = ""
    # At most 2 calls: the original and one repair.
    for _ in range(2):
        # Try to get and validate an answer.
        try:
            # Ask the model, validate the answer and return it with no error.
            return build(llm.complete_json(system, prompt, model)), ""
        # The model could not be reached at all.
        except LLMError as exc:
            # Not a content problem, so do not retry here; the orchestrator sends it to human review.
            raise AgentError(str(exc)) from exc
        # The model answered, but the answer was not valid JSON or broke a contract rule.
        except (InvalidModelOutput, ValidationError, ValueError) as exc:
            # Keep the error message.
            error = str(exc)
            # Build a repair prompt: original input plus the exact validation error.
            prompt = (
                # Original input and the error.
                f"{user}\n\nYour previous answer was rejected by schema validation:\n{error}\n"
                # Ask for a corrected JSON object.
                "Return a corrected JSON object only."
            )
    # Both calls produced invalid output; the caller decides the safe fallback.
    return None, error


# Serialize a Pydantic contract to pretty JSON text (used as the agent's user message).
def to_json(model) -> str:
    # mode="json" turns enums and datetimes into plain JSON values.
    return json.dumps(model.model_dump(mode="json"), indent=2)
