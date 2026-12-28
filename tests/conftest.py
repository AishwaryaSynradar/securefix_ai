import json
from pathlib import Path

import pytest

from securefix.schemas import AlertContext, FixProposal, FixRequest, TriageResult

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "schemas" / "examples"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_example(name: str) -> dict:
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeLLM:
    """Returns queued responses in order; an Exception instance is raised instead of returned."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def complete_json(self, system, user, model):
        self.calls.append({"system": system, "user": user, "model": model})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return json.loads(json.dumps(item))


@pytest.fixture()
def alert_context() -> AlertContext:
    return AlertContext.model_validate(load_example("alert_context"))


@pytest.fixture()
def triage() -> TriageResult:
    return TriageResult.model_validate(load_example("triage_result"))


@pytest.fixture()
def fix_proposal() -> FixProposal:
    return FixProposal.model_validate(load_example("fix_proposal"))


@pytest.fixture()
def fix_request(alert_context, triage) -> FixRequest:
    return FixRequest(alert_context=alert_context, triage=triage, attempt=1)


def llm_triage_output(**overrides) -> dict:
    data = load_example("triage_result")
    for key in ("alert_number", "prompt_version", "model"):
        data.pop(key)
    data.update(overrides)
    return data


def llm_fix_output(**overrides) -> dict:
    data = load_example("fix_proposal")
    for key in ("alert_number", "attempt", "prompt_version", "model"):
        data.pop(key)
    data.update(overrides)
    return data
