from pathlib import Path

from view_support import viewing_client, write_run, write_verified_session

PAGE = (Path(__file__).resolve().parents[1] / "securefix" / "web" / "index.html").read_text(encoding="utf-8")


def test_audit_api_still_lists_saved_records(tmp_path, monkeypatch):
    client, settings, db, _gh, _repo_id = viewing_client(tmp_path, monkeypatch)
    write_verified_session(settings, db, "s-audit")
    write_run(settings, db, "run-audit")
    body = client.get("/api/audit").json()
    kinds = {event["kind"] for event in body["events"]}
    assert kinds == {"retrieval", "run"}


def test_audit_menu_is_removed():
    assert 'href="#/audit"' not in PAGE
    assert 'data-page="audit"' not in PAGE
    assert "async function audit()" not in PAGE
