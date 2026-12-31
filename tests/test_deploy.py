"""The hosted dashboard must be password protected and work behind HTTPS."""

import pytest
from fastapi.testclient import TestClient

from securefix.deploy import create

HOST = "securefix-test.onrender.com"


def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", HOST)
    monkeypatch.setenv("SECUREFIX_DASHBOARD_PASSWORD", "a-long-test-password")
    return TestClient(create(), base_url=f"https://{HOST}")


def test_password_is_required(monkeypatch):
    web = client(monkeypatch)
    assert web.get("/").status_code == 401
    assert web.get("/", auth=("admin", "wrong")).status_code == 401
    assert web.get("/", auth=("admin", "a-long-test-password")).status_code == 200


def test_https_origin_is_accepted_and_foreign_origin_refused(monkeypatch):
    web = client(monkeypatch)
    web.auth = ("admin", "a-long-test-password")
    headers = {"X-SecureFix": "1", "Origin": f"https://{HOST}"}
    assert web.post("/api/repositories/branches", json={}, headers=headers).status_code != 403
    headers["Origin"] = "https://evil.example"
    assert web.post("/api/repositories/branches", json={}, headers=headers).status_code == 403


def test_refuses_to_start_without_a_password(monkeypatch):
    monkeypatch.delenv("SECUREFIX_DASHBOARD_PASSWORD", raising=False)
    with pytest.raises(RuntimeError):
        create()
