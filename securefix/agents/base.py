"""Shared call-and-validate loop for both agents."""

from __future__ import annotations

import json
from typing import TypeVar
from collections.abc import Callable

from pydantic import ValidationError

from securefix.llm import InvalidModelOutput, LLMClient, LLMError

T = TypeVar("T")


class AgentError(RuntimeError):
    """The agent could not run (LLM unreachable). Routed to NEEDS_HUMAN_REVIEW, not retried."""


def call_with_repair(
    llm: LLMClient,
    system: str,
    user: str,
    model: str,
    build: Callable[[dict], T],
) -> tuple[T | None, str]:
    """Call the model, validate with `build`, and allow one repair round.

    Returns (result, "") on success or (None, error) when the output is still invalid.
    Raises AgentError when the model cannot be reached.
    """
    prompt = user
    error = ""
    for _ in range(2):
        try:
            return build(llm.complete_json(system, prompt, model)), ""
        except LLMError as exc:
            raise AgentError(str(exc)) from exc
        except (InvalidModelOutput, ValidationError, ValueError) as exc:
            error = str(exc)
            prompt = (
                f"{user}\n\nYour previous answer was rejected by schema validation:\n{error}\n"
                "Return a corrected JSON object only."
            )
    return None, error


def to_json(model) -> str:
    return json.dumps(model.model_dump(mode="json"), indent=2)
