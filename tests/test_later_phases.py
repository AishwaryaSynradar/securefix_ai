import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.identity import compare_findings, finding_identity
from securefix.intake import IntakeError, extract_archive, validate_archive_url
from securefix.isolation import assert_execution_allowed, isolation_status
from securefix.languages import adapter_status, detect_languages
from securefix.schemas import CheckName, CheckResult, CheckStatus, ValidationOutcome
from securefix.validation.runner import compute_overall
from test_api import H, make_settings
from test_phase1 import app_for


def test_missing_mandatory_status_is_not_a_pass():
    checks = [CheckResult(name=name, status=CheckStatus.PASSED) for name in (
        CheckName.POLICY, CheckName.SANDBOX_APPLY, CheckName.COMPILE, CheckName.RUFF,
        CheckName.TESTS, CheckName.CODEQL_RESCAN, CheckName.ALERT_RESOLVED)]
    checks.append(CheckResult(name=CheckName.NO_NEW_ALERTS, status=CheckStatus.NOT_CONFIGURED))
    assert compute_overall(checks, python_changed=True) is ValidationOutcome.ERROR


def test_language_detection_and_unsupported_adapter():
    detected = detect_languages(["app/main.py", "web/app.js", "node_modules/x.js", "requirements.txt"])
    assert detected["languages"]["python"] >= 1
    assert "node_modules/x.js" in detected["excluded_generated_paths"]
    status = adapter_status("java")
    assert status["supported"] is False


def test_new_execution_stays_blocked():
    assert isolation_status()["ready_for_new_execution"] is False
    with pytest.raises(PermissionError):
        assert_execution_allowed("local-folder")


def test_archive_rejects_private_url_and_traversal(tmp_path):
    with pytest.raises(IntakeError):
        validate_archive_url("https://127.0.0.1/src.zip")
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.py", "print(1)")
    with pytest.raises(IntakeError):
        extract_archive(archive, tmp_path / "out")


def test_finding_identity_compare():
    previous = [{"repo": "o/r", "rule_id": "py/sql", "path": "a.py", "line": 4}]
    current = [{"repo": "o/r", "rule_id": "py/sql", "path": "a.py", "line": 4},
               {"repo": "o/r", "rule_id": "py/xss", "path": "b.py", "line": 9}]
    result = compare_findings(previous, current)
    assert len(result["persistent"]) == 1 and len(result["newly_detected"]) == 1
    assert finding_identity("o/r", "py/sql", "a.py", 4) == "o/r|py/sql|a.py|4"


def test_investigation_uses_saved_context(tmp_path):
    settings = make_settings(tmp_path)
    folder = tmp_path / "run1"
    folder.mkdir()
    (folder / "summary.json").write_text(json.dumps([{"alert": 7, "final_status": "FAILED"}]), encoding="utf-8")
    (folder / "alert-7.json").write_text(json.dumps({"repo": "o/r", "triage": {"vulnerability_summary": "saved"}}),
                                         encoding="utf-8")
    (folder / "context-7.json").write_text(json.dumps({
        "repo": "o/r", "base_ref": "refs/heads/main",
        "alert": {"number": 7, "rule_id": "py/sql", "message": "query",
                  "location": {"path": "app/db.py", "start_line": 4}},
        "data_flow": [{"step": 1, "kind": "sink", "path": "app/db.py", "start_line": 4,
                       "end_line": 4, "message": "sink", "snippet": "execute"}],
        "code_context": [], "context_truncated": False,
    }), encoding="utf-8")
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    data = client.get("/api/alerts/7/investigation").json()
    assert data["context_source"] == "saved"
    assert data["attack_path"] == "saved_sarif"
    assert data["data_flow"][0]["kind"] == "sink"
    batch = client.post("/api/investigations", json={"alerts": [7]}, headers=H).json()
    assert batch["remediation_started"] is False


def test_local_and_archive_sources_are_unavailable(tmp_path, monkeypatch):
    client, _settings = app_for(tmp_path, monkeypatch)
    local = client.post("/api/local/sessions", json={"folder": str(tmp_path), "permission": True}, headers=H)
    archive = client.post("/api/archives/inspect", json={"url": "https://example.com/src.zip"}, headers=H)
    assert local.status_code == 400 and archive.status_code == 400
    assert "GitHub repository URL" in local.json()["detail"]


def test_intelligence_does_not_invent_findings(tmp_path, monkeypatch):
    client, _settings = app_for(tmp_path, monkeypatch)
    data = client.get("/api/intelligence").json()
    assert data["findings"] is None and data["findings_available"] is False
    assert data["accepted_rate_denominator"] == "saved alert results"


def test_pull_states_stay_separate(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    monkeypatch.setattr("securefix.cli._github", lambda s: (_ for _ in ()).throw(RuntimeError("offline")))
    folder = tmp_path / "runpr"
    folder.mkdir()
    (folder / "summary.json").write_text(json.dumps([
        {"alert": 1, "final_status": "PR_CREATED", "pr": "https://github.com/o/r/pull/4"}]), encoding="utf-8")
    (folder / "alert-1.json").write_text(json.dumps({"repo": "o/r"}), encoding="utf-8")
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    row = client.get("/api/pulls").json()[0]
    assert row["ai_accepted"] is True
    assert row["human_approved"] is None and row["merged"] is None
