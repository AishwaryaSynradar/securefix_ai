import copy
import dataclasses
import threading
import time

import pytest
from fastapi.testclient import TestClient

from securefix import cli
from securefix.api import create_app, progress
from securefix.config import load_settings
from securefix.github import GitHubError
from securefix.orchestrator import Orchestrator
from securefix.schemas import TriageVerdict, ValidationOutcome

from conftest import load_example, load_fixture
from test_orchestrator import FakeFix, FakePR, FakeReview, FakeValidator
from view_support import connected_app, write_verified_session

H = {"X-SecureFix": "1"}


def wire(monkeypatch, settings, gate=None, fail=False):
    """Replace GitHub, the context builder and the models with fakes."""
    from securefix.schemas import AlertContext, FixProposal, TriageResult

    ctx = AlertContext.model_validate(load_example("alert_context"))
    triage = TriageResult.model_validate(load_example("triage_result"))
    fp = load_example("fix_proposal")
    one = load_fixture("codeql_alert_sqli.json")
    one["number"] = 1
    two = copy.deepcopy(one)
    two["number"] = 2
    two["rule"].update(id="py/command-line-injection", description="Command injection",
                       security_severity_level="critical")
    three = copy.deepcopy(one)
    three["number"] = 3
    three["rule"].update(id="py/cookie-injection", description="Cookie injection", security_severity_level="medium")

    class GH:
        def list_alerts(self, repo, ref=None):
            return [one, two, three]

    class Builder:
        def __init__(self, client, window=15, max_lines_per_file=200):
            pass

        def build(self, repo, alert, run_id):
            if gate:
                gate.wait(5)
            if fail:
                raise RuntimeError(f"boom {settings.github_token}")
            a = ctx.alert.model_copy(update={"number": alert["number"], "rule_id": alert["rule"]["id"]})
            return ctx.model_copy(update={"run_id": run_id, "repo": repo, "alert": a})

    class Review(FakeReview):
        def run(self, c):
            base = triage.model_copy(update={"alert_number": c.alert.number})
            if c.alert.number == 2:
                return base.model_copy(update={"verdict": TriageVerdict.FALSE_POSITIVE,
                                               "false_positive_reason": "strict allow-list"})
            return base

    class Fix(FakeFix):
        def run(self, request):
            return super().run(request).model_copy(update={"alert_number": request.alert_context.alert.number})

    class Validator:
        def validate(self, c, t, p):
            outcome = ValidationOutcome.PASSED if c.alert.number == 1 else ValidationOutcome.FAILED
            return FakeValidator(outcome).validate(c, t, p)

        def undo(self, c, sha):
            return "restored"

    def build(s, client):
        return Orchestrator(Review(), Fix(FixProposal.model_validate(fp)), Validator(), FakePR(), s.runs_dir)

    monkeypatch.setattr(cli, "_github", lambda s: GH())
    monkeypatch.setattr(cli, "ContextBuilder", Builder)
    monkeypatch.setattr(cli, "build_orchestrator", build)


def make_settings(tmp_path):
    return dataclasses.replace(load_settings(), target_repo="o/r", target_ref="refs/heads/main", runs_dir=tmp_path,
                               retrievals_dir=tmp_path / "retrievals", mysql_host="", mysql_user="", mysql_database="",
                               github_token="ghsecret", openai_api_key="sksecret", max_attempts=3)


@pytest.fixture()
def app_client(tmp_path, monkeypatch):
    gate = threading.Event()
    client, settings, db, _repo_id = connected_app(tmp_path, monkeypatch, wire, gate)
    write_verified_session(settings, db, "alerts", findings=[
        {"repo": "o/r", "alert_number": number, "instance_ref": "refs/heads/main", "session_id": "alerts",
         "rule_id": "py/sql", "severity": "high", "path": "app.py", "line": number}
        for number in (1, 2, 3)
    ])
    return client, gate


def start_run(client, alerts):
    confirmed = client.post("/api/runs/confirm",
                            json={"repo": "o/r", "ref": "refs/heads/main", "alerts": alerts}, headers=H)
    assert confirmed.status_code == 200, confirmed.text
    return client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": alerts,
                                          "confirmation_id": confirmed.json()["confirmation_id"]}, headers=H)


def wait(client, run_id):
    for _ in range(100):
        r = client.get(f"/api/runs/{run_id}").json()
        if r["state"] != "running":
            return r
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_full_run_through_api(app_client):
    client, gate = app_client
    assert "SecureFix AI" in client.get("/").text
    cfg = client.get("/api/config")
    assert "secret" not in cfg.text and cfg.json()["repo"] == "o/r"
    assert {a["status"] for a in client.get("/api/alerts").json()} == {"NOT_STARTED"}

    run_id = start_run(client, [1, 2]).json()["run_id"]
    assert start_run(client, [3]).status_code == 409
    live = {a["number"]: a["status"] for a in client.get("/api/alerts").json()}
    assert live == {1: "RUNNING", 2: "RUNNING", 3: "NOT_STARTED"}
    gate.set()

    done = wait(client, run_id)
    first, second = done["alerts"]
    assert first["final_status"] == "PR_CREATED" and {s["state"] for s in first["steps"]} == {"done"}
    assert [s["state"] for s in second["steps"]] == ["done", "done"] + ["skipped"] * 4
    record = client.get(f"/api/runs/{run_id}/alerts/1").json()
    assert record["attempts"][0]["review"]["decision"] == "ACCEPTED" and record["rule_id"]
    after = {a["number"]: a for a in client.get("/api/alerts").json()}
    assert after[1]["status"] == "PR_CREATED" and after[2]["run_id"] == run_id
    assert client.get("/api/runs").json()[0]["run_id"] == run_id


def test_api_guards(app_client):
    client, _ = app_client
    assert client.post("/api/runs", json={"alerts": [1]}).status_code == 403
    evil = {**H, "Origin": "http://evil.test"}
    assert client.post("/api/runs", json={"alerts": [1]}, headers=evil).status_code == 403
    assert client.get("/api/config", headers={"Host": "evil.test"}).status_code == 400
    missing = client.post("/api/runs/confirm",
                          json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [99]}, headers=H)
    assert missing.status_code == 400
    assert client.post("/api/runs", json={"alerts": []}, headers=H).status_code == 422
    bare = client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert bare.status_code == 422
    assert client.get("/api/runs/..%2F..").status_code == 404
    assert client.get("/api/runs/missing/alerts/1").status_code == 404


def test_failed_run_hides_secrets(tmp_path, monkeypatch):
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch, lambda mp, settings, gate=None: wire(mp, settings, fail=True))
    run_id = start_run(client, [1, 2]).json()["run_id"]
    r = wait(client, run_id)
    assert r["state"] == "done" and [a["final_status"] for a in r["alerts"]] == ["NEEDS_HUMAN_REVIEW"] * 2
    assert r["alerts"][0]["steps"][0]["state"] == "failed"
    record = client.get(f"/api/runs/{run_id}/alerts/2").json()
    assert record["status_reason"] == "Unexpected error: boom ***"
    assert "ghsecret" not in (tmp_path / run_id / "alert-1.json").read_text()

    monkeypatch.setattr(cli, "run_alerts", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down sksecret")))
    run_id = start_run(client, [1]).json()["run_id"]
    r = wait(client, run_id)
    assert r["state"] == "error" and r["error"] == "down ***"


def test_api_error_responses(tmp_path, monkeypatch):
    client, settings, _db, _repo_id = connected_app(tmp_path, monkeypatch, wire)

    def app(**kw):
        return TestClient(create_app(dataclasses.replace(settings, **kw)), base_url="http://127.0.0.1")

    assert app(target_repo="").get("/api/alerts").status_code == 404
    assert client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1],
                                          "confirmation_id": "x", "sandbox": "docker"}, headers=H).status_code == 422
    monkeypatch.setattr(cli, "build_orchestrator", lambda *a: (_ for _ in ()).throw(cli.LLMError("no key")))
    assert start_run(client, [1]).status_code == 400
    monkeypatch.setattr(cli, "_github", lambda s: (_ for _ in ()).throw(GitHubError("bad ghsecret")))
    r = client.post("/api/retrievals", json={}, headers=H)
    assert r.status_code == 502 and r.json()["detail"] == "bad ***"


def test_saved_runs_are_masked_and_malformed_ignored(tmp_path, monkeypatch):
    import json
    client, _settings, _db, _repo_id = connected_app(tmp_path, monkeypatch)
    bad, good = tmp_path / "bad", tmp_path / "good"
    bad.mkdir()
    good.mkdir()
    (bad / "summary.json").write_text('{"x": 1}')
    (bad / "alert-1.json").write_text("[]")
    (good / "summary.json").write_text(json.dumps([{"alert": 1, "final_status": "FAILED", "reason": "sksecret"}]))
    (good / "alert-1.json").write_text(json.dumps({"repo": "o/r", "attempts": [], "status_reason": "ghsecret"}))
    (good / "context-1.json").write_text(json.dumps({"repo": "o/r", "base_ref": "refs/heads/main"}))
    (good / "alert-1.trace.jsonl").write_text(json.dumps({"event": "triage_error", "error": "sksecret"}) + "\n1\n")
    runs = client.get("/api/runs")
    assert [r["run_id"] for r in runs.json()] == ["good"] and "sksecret" not in runs.text
    assert "sksecret" not in client.get("/api/runs/good").text
    assert client.get("/api/runs/good/alerts/1").json()["status_reason"] == "***"
    assert client.get("/api/runs/bad/alerts/1").status_code == 404
    assert "ghsecret" in (good / "alert-1.json").read_text()


def test_progress_resets_on_retry():
    events = [{"event": "start"}, {"event": "triage", "verdict": "REAL_ISSUE"},
              {"event": "fix", "attempt": 1, "status": "FIX_PROPOSED"},
              {"event": "validate", "attempt": 1, "overall": "FAILED"},
              {"event": "begin", "stage": "fix", "attempt": 2}]
    p = progress(events, True)
    assert p["attempt"] == 2
    assert [s["state"] for s in p["steps"]] == ["done", "done", "running", "waiting", "waiting", "waiting"]
