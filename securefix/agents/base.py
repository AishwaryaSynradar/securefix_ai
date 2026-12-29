"""Shared call-and-validate loop for both agents."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Turn contracts into JSON text for the prompt.
import json
# Type of the "build" function passed in by each agent.
from collections.abc import Callable
# Lets the orchestrator observe repair rounds.
from contextvars import ContextVar
# Generic type for "whatever contract the agent builds".
from typing import TypeVar

# Raised by Pydantic when the model output does not match a contract.
from pydantic import ValidationError

# LLM interface and its error types.
from securefix.llm import InvalidModelOutput, LLMClient, LLMError
# Contracts used by the shared helpers.
from securefix.schemas import AlertContext, CodeSnippet

# Placeholder for the contract type returned by `build` (TriageResult or FixProposal).
T = TypeVar("T")


# Raised when an agent cannot run at all (LLM unreachable).
class AgentError(RuntimeError):
    """The agent could not run (LLM unreachable). Routed to NEEDS_HUMAN_REVIEW, not retried."""


# Called with the validation error whenever a repair round starts.
repair_hook: ContextVar[Callable[[str], None] | None] = ContextVar("repair_hook", default=None)


# Line-numbered view of code windows.
def numbered(snippets: list[CodeSnippet]) -> list[dict]:
    return [{"path": s.path,
             "lines": "\n".join(f"{s.start_line + i}: {line}" for i, line in enumerate(snippet_lines(s)))}
            for s in snippets]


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
    for round_ in range(2):
        if round_ and (hook := repair_hook.get()):
            hook(error[:500])
        # Raw answer, kept for the repair round.
        answer = None
        # Try to get and validate an answer.
        try:
            # Ask the model.
            answer = llm.complete_json(system, prompt, model)
            # Validate the answer and return it with no error.
            return build(answer), ""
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
                # The rejected answer itself (validation errors alone hide what was sent).
                f"Rejected answer: {json.dumps(answer)[:4000]}\n"
                # Ask for a corrected JSON object.
                "Return a corrected JSON object only."
            )
    # Both calls produced invalid output; the caller decides the safe fallback.
    return None, error


# Lines of a code window, without the final newline added by the context builder.
def snippet_lines(snippet: CodeSnippet) -> list[str]:
    # Drop one trailing newline, then split.
    return snippet.content.removesuffix("\n").split("\n")


# Serialize a request with a line-numbered copy of the code added (used as the agent's user message).
def with_numbered_code(model, ctx: AlertContext, **extra) -> str:
    # Plain JSON form of the request.
    data = model.model_dump(mode="json")
    # One numbered block per code window.
    data["numbered_code"] = numbered(ctx.code_context)
    data.update(extra)
    # Pretty JSON text.
    return json.dumps(data, indent=2)


# Serialize a Pydantic contract to pretty JSON text (used as the agent's user message).
def to_json(model) -> str:
    # mode="json" turns enums and datetimes into plain JSON values.
    return json.dumps(model.model_dump(mode="json"), indent=2)
