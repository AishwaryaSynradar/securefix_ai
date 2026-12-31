import json
import shutil

import pytest
from fastapi.testclient import TestClient

from securefix.api import create_app
from securefix.languages import adapter_status, detect_languages
from securefix.schemas import CheckName, CheckStatus, FixProposal
from securefix.validation.adapters import css_error, html_error, jsx_checker, linter_command
from securefix.validation.sandbox import LocalExecutor, Sandbox
from test_api import H
from test_phase1 import app_for
from test_repositories import enable_memory_mysql, mysql_settings


def proposal(path, diff):
    return FixProposal(
        alert_number=1, attempt=1, status="FIX_PROPOSED", files_changed=[path], unified_diff=diff,
        explanation={"root_cause": "x", "change_summary": "y", "why_secure": "z", "functional_impact": "n"},
        cannot_fix_reason=None, prompt_version="fix-v3", model="m",
    )


def checks_for(tmp_path, name, before, after):
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / name).write_text(before, encoding="utf-8")
    diff = f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-{before.rstrip()}\n+{after.rstrip()}\n"
    return {c.name: c for c in Sandbox(LocalExecutor(), 60).run_checks(ws, proposal(name, diff))}


def test_detects_requested_stack():
    detected = detect_languages(
        ["app.py", "index.php", "web/app.js", "web/view.jsx", "page.html", "site.css", "lib/jquery.min.js"],
        {"package.json": json.dumps({"dependencies": {"react": "18.0.0", "jquery": "3.7.0"}}),
         "web/app.js": "import React from 'react';\n"},
    )
    for name in ("python", "php", "javascript", "html", "css", "jquery", "react"):
        assert detected["languages"][name] >= 1


def test_html_and_css_syntax_helpers():
    assert html_error("<div><p>ok</p></div>") == ""
    assert html_error("<div><span>broken</div>")
    assert css_error("a { color: red; }") == ""
    assert css_error("a { color: red;")
    assert css_error('a { content: "oops; }')


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("node"), reason="needs git and node")
def test_javascript_syntax_error_fails(tmp_path):
    checks = checks_for(tmp_path, "app.js", "const x = 1;\n", "const x = ;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.FAILED


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("php"), reason="needs git and php")
def test_php_syntax_error_fails(tmp_path):
    checks = checks_for(tmp_path, "index.php", "<?php echo 1;\n", "<?php echo ;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.FAILED


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_html_broken_markup_fails(tmp_path):
    checks = checks_for(tmp_path, "page.html", "<div>ok</div>\n", "<div>broken\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.FAILED


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("node"), reason="needs git and node")
def test_javascript_without_linter_is_not_a_pass(tmp_path, monkeypatch):
    monkeypatch.setattr("securefix.validation.sandbox.linter_command", lambda *a, **k: None)
    checks = checks_for(tmp_path, "app.js", "const x = 1;\n", "const x = 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.PASSED
    assert checks[CheckName.RUFF].status is CheckStatus.NOT_CONFIGURED


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_missing_node_is_not_configured(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr("securefix.validation.sandbox.shutil.which",
                        lambda name: None if name == "node" else real_which(name))
    checks = checks_for(tmp_path, "app.js", "const x = 1;\n", "const x = 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.NOT_CONFIGURED


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_jsx_without_checker_needs_human_review(tmp_path, monkeypatch):
    monkeypatch.setattr("securefix.validation.sandbox.jsx_checker", lambda workspace: None)
    checks = checks_for(tmp_path, "view.jsx", "const x = 1;\n", "const x = 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.NEEDS_HUMAN_REVIEW


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("node"), reason="needs git and node")
def test_jsx_compile_uses_installed_typescript(tmp_path):
    if not jsx_checker(tmp_path):
        pytest.skip("needs the TypeScript compiler")
    checks = checks_for(tmp_path, "view.jsx", "const x = 1;\n", "const x = 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.PASSED


def test_javascript_adapter_follows_node():
    status = adapter_status("javascript")
    assert status["supported"] is bool(shutil.which("node"))


def test_installed_linters_are_found_outside_the_workspace(tmp_path):
    js = linter_command("javascript", tmp_path, ["app.js"])
    php = linter_command("php", tmp_path, ["index.php"])
    assert js and js[0] == "node" and js[-1] == "app.js"
    assert php and php[0] == "php" and php[-1] == "index.php"


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("node"), reason="needs git and node")
def test_javascript_lint_uses_installed_eslint(tmp_path):
    checks = checks_for(tmp_path, "app.js", "const x = 1;\n", "const x = 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.PASSED
    assert checks[CheckName.RUFF].status is CheckStatus.PASSED
    assert checks[CheckName.TESTS].status is CheckStatus.PASSED
    assert "no JavaScript tests in this repository" in checks[CheckName.TESTS].details


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("php"), reason="needs git and php")
def test_php_lint_ignores_existing_phpcs_issues(tmp_path):
    checks = checks_for(tmp_path, "index.php", "<?php echo 1;\n", "<?php echo 2;\n")
    assert checks[CheckName.COMPILE].status is CheckStatus.PASSED
    assert checks[CheckName.RUFF].status is CheckStatus.PASSED


def test_other_repo_still_cannot_start_a_fix(tmp_path, monkeypatch):
    _client, _settings = app_for(tmp_path, monkeypatch)
    settings = mysql_settings(tmp_path)
    enable_memory_mysql(monkeypatch)
    client = TestClient(create_app(settings), base_url="http://127.0.0.1")
    connected = client.post("/api/sources/github", json={
        "url": "https://github.com/other/repo", "branch": "main", "fixing_branch": "dev",
    }, headers=H)
    assert connected.json()["read_only"] is False
    refused = client.post("/api/runs/confirm",
                          json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1]}, headers=H)
    assert refused.status_code == 403
    started = client.post("/api/runs", json={"repo": "o/r", "ref": "refs/heads/main", "alerts": [1],
                                             "confirmation_id": "missing"}, headers=H)
    assert started.status_code == 403
