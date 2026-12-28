"""Thin OpenAI wrapper that returns one JSON object per call."""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Protocol


class LLMError(RuntimeError):
    """The model could not be reached after retries (network, auth, rate limit, timeout)."""


class InvalidModelOutput(ValueError):
    """The model answered, but not with a JSON object."""


class LLMClient(Protocol):
    def complete_json(self, system: str, user: str, model: str) -> dict: ...


class OpenAIJSONClient:
    def __init__(self, api_key: str, timeout_s: float = 90.0, max_retries: int = 3):
        if not api_key:
            raise LLMError("OPENAI_API_KEY is not set")
        from openai import OpenAI

        # The SDK retries timeouts, 429 and 5xx with exponential backoff.
        self._client = OpenAI(api_key=api_key, timeout=timeout_s, max_retries=max_retries)

    def complete_json(self, system: str, user: str, model: str) -> dict:
        import openai

        try:
            resp = self._client.chat.completions.create(
                model=model,
                temperature=0,
                response_format={"type": "json_object"},
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            )
        except openai.OpenAIError as exc:
            raise LLMError(f"OpenAI call failed: {exc}") from exc
        return parse_json_object(resp.choices[0].message.content or "")


def parse_json_object(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InvalidModelOutput(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InvalidModelOutput("top-level JSON value is not an object")
    return data


_VERSION_RE = re.compile(r"<!--\s*prompt_version:\s*([\w.-]+)\s*-->")


def load_prompt(name: str) -> tuple[str, str]:
    """Return (prompt_text, prompt_version) for securefix/prompts/<name>.md."""
    text = resources.files("securefix.prompts").joinpath(f"{name}.md").read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    return text, match.group(1) if match else "unversioned"
