import json
import threading

from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.outcomes import derive_record_outcome, interpret_pull, interpret_reviews, validation_outcome
from test_api import H, app_client, make_settings, start_run, wait, wire
from view_support import connected_app, write_run


CHECKS = [
    "policy", "sandbox_apply", "compile", "ruff", "tests",
    "codeql_rescan", "alert_resolved", "no_new_alerts",
]


def passed_report():
    return {"overall": "PASSED", "checks": [{"name": name, "status": "PASSED"} for name in CHECKS]}


def record(**overrides):
    data = {
        "run_id": "run1", "repo": "o/r", "alert_number": 1, "final_status": "PR_CREATED",
        "status_reason": "All validation checks passed and review accepted attempt 1; draft PR opened.",
        "triage": {"verdict": "REAL_ISSUE"},
        "attempts": [{
            "fix_proposal": {"status": "FIX_PROPOSED"},
            "validation_report": passed_report(),
            "review": {"decision": "ACCEPTED"},
        }],
        "pr": {"url": "https://github.com/o/r/pull/4", "number": 4, "draft": True},
        "finished_at": "2026-01-01T00:00:00+00:00",
    }
    data.update(overrides)
    return data


def test_draft_pr_is_not_a_fixed_vulnerability():
    outcome = derive_record_outcome(record())
    assert outcome["final_status"] == "PR_CREATED"
    assert outcome["remediation_outcome"] == "draft_pr_created"
    assert outcome["remediation_outcome"] != "fixed"
    assert outcome["validation_outcome"]["status"] == "passed"
    assert outcome["human_github_decision"] == "unknown"


def test_validation_failure_and_missing_checks_stay_visible():
    failed = record(final_status="FAILED", status_reason="Validation failed on all 3 attempts; last: tests",
                    pr=None, attempts=[{"fix_proposal": {"status": "FIX_PROPOSED"},
                                        "validation_report": {"overall": "FAILED", "checks": [
                                            {"name": name, "status": "FAILED" if name == "tests" else "PASSED"}
                                            for name in CHECKS]},
                                        "review": None}])
    outcome = derive_record_outcome(failed)
    assert outcome["execution_result"] == "validation_failure"
    assert outcome["validation_outcome"]["failed_checks"] == ["tests"]
    assert outcome["remediation_outcome"] == "not_remediated"

    missing = validation_outcome({"overall": "PASSED", "checks": [{"name": "policy", "status": "PASSED"}]})
    assert missing["status"] == "unavailable"
    assert "tests" in missing["missing_checks"]

    unavailable = derive_record_outcome(record(
        final_status="NEEDS_HUMAN_REVIEW",
        status_reason="Validation infrastructure error on attempt 1: sandbox",
        pr=None,
        attempts=[{"fix_proposal": {"status": "FIX_PROPOSED"},
                   "validation_report": {"overall": "ERROR", "checks": [
                       {"name": name, "status": "ERROR" if name == "sandbox_apply" else "SKIPPED"}
                       for name in CHECKS]},
                   "review": None}]))
    assert unavailable["execution_result"] == "unavailable_validation"
    assert unavailable["validation_outcome"]["status"] == "unavailable"
    assert unavailable["independent_review"] == "not_run"


def test_fix_generation_failure_and_interruption():
    failed = derive_record_outcome(record(
        final_status="FAILED", status_reason="Fix Agent returned CANNOT_FIX: unsafe",
        pr=None, attempts=[{"fix_proposal": {"status": "CANNOT_FIX"}, "validation_report": None, "review": None}]))
    assert failed["ai_recommendation"] == "CANNOT_FIX"
    assert failed["validation_outcome"]["status"] == "unavailable"
    assert failed["remediation_outcome"] == "not_remediated"

    interrupted = derive_record_outcome({"final_status": None, "attempts": [], "status_reason": ""})
    assert interrupted["execution_result"] == "interrupted"
    assert interrupted["remediation_outcome"] == "unknown"


def test_review_order_uses_latest_decisive_current_review():
    reviews = [
        {"id": 1, "state": "APPROVED", "submitted_at": "2026-01-01T00:00:00Z",
         "user": {"login": "first"}, "commit_id": "abc"},
        {"id": 2, "state": "COMMENTED", "submitted_at": "2026-01-02T00:00:00Z",
         "user": {"login": "commenter"}, "commit_id": "abc"},
        {"id": 3, "state": "CHANGES_REQUESTED", "submitted_at": "2026-01-03T00:00:00Z",
         "user": {"login": "later"}, "commit_id": "abc"},
    ]
    decision = interpret_reviews(reviews, "abc")
    assert decision["human_approved"] is False
    assert decision["reviewer"] == "later"
    assert decision["reviewed_at"] == "2026-01-03T00:00:00Z"


def test_commented_pending_dismissed_and_outdated_reviews():
    assert interpret_reviews([{"id": 1, "state": "COMMENTED", "submitted_at": "2026-01-01T00:00:00Z"}])["human_approved"] is None
    assert interpret_reviews([{"id": 1, "state": "PENDING", "submitted_at": "2026-01-01T00:00:00Z"}])["human_approved"] is None
    assert interpret_reviews([])["human_approved"] is None
    dismissed = interpret_reviews([
        {"id": 1, "state": "APPROVED", "submitted_at": "2026-01-01T00:00:00Z", "commit_id": "abc"},
        {"id": 2, "state": "DISMISSED", "submitted_at": "2026-01-02T00:00:00Z", "commit_id": "abc"},
    ], "abc")
    assert dismissed["human_approved"] is True
    outdated = interpret_reviews([
        {"id": 1, "state": "APPROVED", "submitted_at": "2026-01-01T00:00:00Z", "commit_id": "old"},
    ], "new")
    assert outdated["human_approved"] is None
    unknown_commit = interpret_reviews([
        {"id": 1, "state": "APPROVED", "submitted_at": "2026-01-01T00:00:00Z"},
    ], "new")
    assert unknown_commit["human_approved"] is True


def test_lookup_failure_stays_separate_from_no_reviews():
    failed = interpret_pull(None, [], "offline")
    assert failed["lookup_status"] == "failed"
    assert failed["human_approved"] is None and failed["merged"] is None
    assert failed["pull_request"] == "lookup_failed"
    empty = interpret_pull({"state": "open", "draft": True, "merged": False, "head": {"sha": "abc"}}, [])
    assert empty["lookup_status"] == "ok"
    assert empty["human_approved"] is None
    assert empty["merged"] is False
    assert empty["pull_request"] == "draft"
    merged = interpret_pull({"state": "closed", "draft": False, "merged": True}, [])
    assert merged["merged"] is True and merged["pull_request"] == "merged"


def write_pull_run(tmp_path):
    folder = tmp_path / "runpr"
    folder.mkdir()
    (folder / "summary.json").write_text(json.dumps([
        {"alert": 1, "final_status": "PR_CREATED", "pr": "https://github.com/o/r/pull/4"}]), encoding="utf-8")
    (folder / "alert-1.json").write_text(json.dumps(record()), encoding="utf-8")


def test_pull_api_does_not_treat_comment_as_approval(tmp_path, monkeypatch):
    client, settings, db, _repo_id = connected_app(tmp_path, monkeypatch)
    write_run(settings, db, "runpr", status="PR_CREATED",
              pr={"url": "https://github.com/o/r/pull/4", "number": 4, "draft": True})
    row = client.get("/api/pulls").json()[0]
    assert row["lookup_status"] == "unavailable"
    assert row["human_approved"] is None
    assert row["draft"] is True and row["merged"] is None
    assert row["pull_request"] == "draft_recorded"
    assert row["ai_accepted"] is True


def test_saved_result_exposes_derived_outcome(tmp_path, monkeypatch):
    client, settings, db, _repo_id = connected_app(tmp_path, monkeypatch)
    folder = tmp_path / "run1"
    folder.mkdir()
    saved = record()
    (folder / "alert-1.json").write_text(json.dumps(saved), encoding="utf-8")
    (folder / "context-1.json").write_text(json.dumps({"repo": "o/r", "base_ref": "refs/heads/main"}), encoding="utf-8")
    db["runs"]["run1"] = {
        "run_id": "run1", "operation_id": "run:run1", "repo": "o/r", "ref_name": "refs/heads/main",
        "json_path": str(folder), "persistence_complete": 1, "created_at": "2026-01-01",
    }
    body = client.get("/api/runs/run1/alerts/1").json()
    assert body["final_status"] == "PR_CREATED"
    assert body["outcome"]["remediation_outcome"] == "draft_pr_created"
    assert json.loads((folder / "alert-1.json").read_text(encoding="utf-8"))["final_status"] == "PR_CREATED"
    assert "outcome" not in json.loads((folder / "alert-1.json").read_text(encoding="utf-8"))


def test_consumed_confirmation_cannot_be_reused(tmp_path, monkeypatch):
    gate = threading.Event()
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch, wire, gate)
    confirmed = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    body = {"repo": "o/r", "ref": "refs/heads/main", "alerts": [1], "confirmation_id": confirmed.json()["confirmation_id"]}
    first = client.post("/api/runs", json=body, headers=H)
    assert first.status_code == 202
    reused = client.post("/api/runs", json=body, headers=H)
    assert reused.status_code == 403
    gate.set()
    wait(client, first.json()["run_id"])
    later = start_run(client, [1])
    assert later.status_code == 202
    gate.set()
    wait(client, later.json()["run_id"])


def test_simultaneous_start_requests_allow_one_run(tmp_path, monkeypatch):
    gate = threading.Event()
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch, wire, gate)
    first = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    second = client.post("/api/runs/confirm", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [2]}, headers=H)
    results = []

    def start(confirmation, alert):
        results.append(client.post("/api/runs", json={
            "repo": "o/r", "ref": "refs/heads/main", "alerts": [alert],
            "confirmation_id": confirmation,
        }, headers=H).status_code)

    threads = [
        threading.Thread(target=start, args=(first.json()["confirmation_id"], 1)),
        threading.Thread(target=start, args=(second.json()["confirmation_id"], 2)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [202, 409]
    gate.set()
