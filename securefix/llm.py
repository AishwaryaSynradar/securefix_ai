"""Thin OpenAI wrapper that returns one JSON object per call."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Parse the model's JSON answer.
import json
# Regular expression to read the prompt version from the prompt file.
import re
# Read prompt files that ship inside the package.
from importlib import resources
# Describe the LLM interface without depending on a concrete class.
from typing import Protocol


# Raised when OpenAI cannot be reached after retries.
class LLMError(RuntimeError):
    """The model could not be reached after retries (network, auth, rate limit, timeout)."""


# Raised when the model answers with something that is not a JSON object.
class InvalidModelOutput(ValueError):
    """The model answered, but not with a JSON object."""


# Anything with complete_json() can be used as the LLM (real OpenAI or a test fake).
class LLMClient(Protocol):
    # Send a system + user prompt to `model` and return the parsed JSON object.
    def complete_json(self, system: str, user: str, model: str) -> dict: ...


# Real LLM client backed by the OpenAI API.
class OpenAIJSONClient:
    # Create the client; fails fast if no API key is configured.
    def __init__(self, api_key: str, timeout_s: float = 90.0, max_retries: int = 3, max_tokens: int | None = None):
        # Without a key every call would fail, so stop early with a clear message.
        if not api_key:
            # Report the missing key.
            raise LLMError("OPENAI_API_KEY is not set")
        # Import here so tests and offline commands do not need the OpenAI package loaded.
        from openai import OpenAI

        # The SDK retries timeouts, 429 and 5xx with exponential backoff.
        self._client = OpenAI(api_key=api_key, timeout=timeout_s, max_retries=max_retries)
        # Optional output cap (used by evaluation) and the usage of the latest call.
        self.max_tokens, self.last_usage = max_tokens, None

    # Call the chat completion API and return the JSON object it produced.
    def complete_json(self, system: str, user: str, model: str) -> dict:
        # Needed for the OpenAI exception base class.
        import openai

        cap = getattr(self, "max_tokens", None)
        self.last_usage = None
        # Network and API errors are converted to LLMError below.
        try:
            # One chat completion request.
            resp = self._client.chat.completions.create(
                # Model name from settings.
                model=model,
                # Deterministic answers (no randomness).
                temperature=0,
                # Ask OpenAI to return a single JSON object.
                response_format={"type": "json_object"},
                # System prompt (agent instructions) and user message (the JSON input).
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                **({"max_tokens": cap} if cap else {}),
            )
        # Any OpenAI SDK error after its own retries.
        except openai.OpenAIError as exc:
            # Wrap it so callers only need to handle LLMError.
            raise LLMError(f"OpenAI call failed: {exc}") from exc
        usage = getattr(resp, "usage", None)
        if usage is not None:
            self.last_usage = {"input_tokens": usage.prompt_tokens, "output_tokens": usage.completion_tokens}
        # No answer at all.
        if not resp.choices:
            # Unusable output.
            raise InvalidModelOutput("model returned no choices")
        # First answer.
        choice = resp.choices[0]
        # The model refused to answer.
        if getattr(choice.message, "refusal", None):
            # Asking again will not help, so a human decides.
            raise LLMError(f"model refused: {choice.message.refusal}")
        # Cut off by the token limit or a content filter.
        if getattr(choice, "finish_reason", "stop") in ("length", "content_filter"):
            # Unusable output.
            raise InvalidModelOutput(f"model output incomplete ({choice.finish_reason})")
        # Parse the text of the first answer (empty string if None).
        return parse_json_object(choice.message.content or "")


# Parse text into a JSON object (dict), or raise InvalidModelOutput.
def parse_json_object(text: str) -> dict:
    # Try to decode the JSON.
    try:
        # Decode the text.
        data = json.loads(text)
    # The text is not valid JSON.
    except json.JSONDecodeError as exc:
        # Report it as invalid model output (the agent will ask for a repair).
        raise InvalidModelOutput(f"not valid JSON: {exc}") from exc
    # Valid JSON but not an object (e.g. a list or a string).
    if not isinstance(data, dict):
        # Report it as invalid model output.
        raise InvalidModelOutput("top-level JSON value is not an object")
    # Return the parsed object.
    return data


# Matches the version marker on the first line of a prompt file, e.g. <!-- prompt_version: review-v0 -->.
_VERSION_RE = re.compile(r"<!--\s*prompt_version:\s*([\w.-]+)\s*-->")


# Load securefix/prompts/<name>.md and return its text and version.
def load_prompt(name: str) -> tuple[str, str]:
    """Return (prompt_text, prompt_version) for securefix/prompts/<name>.md."""
    # Read the prompt file from inside the installed package.
    text = resources.files("securefix.prompts").joinpath(f"{name}.md").read_text(encoding="utf-8")
    # Look for the version marker.
    match = _VERSION_RE.search(text)
    # Every result must be traceable to a prompt version.
    if not match:
        raise LLMError(f"prompt {name}.md has no prompt_version marker")
    return text, match.group(1)
