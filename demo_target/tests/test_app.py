import subprocess
from types import SimpleNamespace

import pytest

from app import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_user_found(client):
    resp = client.get("/user?name=alice")
    assert resp.status_code == 200
    assert resp.get_json()["email"] == "alice@example.com"


def test_user_missing(client):
    assert client.get("/user?name=nobody").status_code == 404


def test_ping(client, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout="pong", returncode=0))
    resp = client.get("/ping?host=example.com")
    assert resp.status_code == 200
    assert resp.get_json()["output"] == "pong"


def test_download(client):
    resp = client.get("/download?file=readme.txt")
    assert resp.status_code == 200
    assert b"demo file" in resp.data


def test_hello(client):
    resp = client.get("/hello?name=Bob")
    assert resp.status_code == 200
    assert b"Hello Bob" in resp.data


def test_prefs(client):
    resp = client.post("/prefs", data="theme: dark\nfont_size: 12\n")
    assert resp.status_code == 200
    assert resp.get_json()["prefs"] == {"theme": "dark", "font_size": 12}


def test_report(client):
    resp = client.get("/report?name=daily.txt")
    assert resp.status_code == 200
    assert b"daily report" in resp.data


def test_report_rejects_bad_name(client):
    assert client.get("/report?name=../secret.txt").status_code == 400
