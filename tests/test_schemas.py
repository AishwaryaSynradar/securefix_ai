import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from securefix.schemas import (
    CONTRACTS,
    FixProposal,
    FixRequest,
    TriageResult,
    TriageVerdict,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "schemas" / "examples"


def load(name: str) -> dict:
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", list(CONTRACTS))
def test_examples_validate(name):
    CONTRACTS[name].model_validate(load(name))


def test_exported_schemas_up_to_date():
    schema_dir = EXAMPLES.parent
    for name, model in CONTRACTS.items():
        on_disk = json.loads((schema_dir / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert on_disk == model.model_json_schema(), f"run `python -m securefix.schemas` ({name})"


def test_unknown_fields_rejected():
    data = load("triage_result")
    data["approved"] = True
    with pytest.raises(ValidationError):
        TriageResult.model_validate(data)


def test_real_issue_requires_guidance():
    data = load("triage_result")
    data["remediation_guidance"] = None
    with pytest.raises(ValidationError):
        TriageResult.model_validate(data)


def test_false_positive_requires_reason():
    data = load("triage_result")
    data["verdict"] = "FALSE_POSITIVE"
    with pytest.raises(ValidationError):
        TriageResult.model_validate(data)


def test_fix_request_rejects_non_real_issue():
    data = load("fix_request")
    data["triage"]["verdict"] = TriageVerdict.NEEDS_HUMAN_REVIEW.value
    with pytest.raises(ValidationError):
        FixRequest.model_validate(data)


def test_fix_request_max_three_attempts():
    data = load("fix_request")
    data["attempt"] = 4
    with pytest.raises(ValidationError):
        FixRequest.model_validate(data)


def test_fix_proposed_requires_diff():
    data = load("fix_proposal")
    data["unified_diff"] = ""
    with pytest.raises(ValidationError):
        FixProposal.model_validate(data)


def test_cannot_fix_requires_reason():
    data = load("fix_proposal")
    data.update(status="CANNOT_FIX", cannot_fix_reason=None)
    with pytest.raises(ValidationError):
        FixProposal.model_validate(data)


def test_pr_must_be_draft():
    from securefix.schemas import RemediationRecord

    data = load("remediation_record")
    data["pr"]["draft"] = False
    with pytest.raises(ValidationError):
        RemediationRecord.model_validate(data)
