"""Runs the real sandbox logic with LocalExecutor against a copy of demo_target."""

import importlib.util
import shutil

import pytest

from securefix.schemas import CheckName, CheckStatus
from securefix.validation.sandbox import LocalExecutor, Sandbox

from conftest import ROOT

pytestmark = pytest.mark.skipif(
    not (importlib.util.find_spec("flask") and importlib.util.find_spec("yaml") and shutil.which("git")),
    reason="needs flask, pyyaml and git",
)

HEADER = "--- a/app/db.py\n+++ b/app/db.py\n"
FIND_USER = "@@ -17,4 +17,4 @@\n def find_user(conn, name):\n" \
            "-    query = f\"SELECT id, name, email FROM users WHERE name = '{name}'\"\n" \
            "-    row = conn.execute(query).fetchone()\n"


@pytest.fixture()
def workspace(tmp_path):
    ws = tmp_path / "ws"
    shutil.copytree(ROOT / "demo_target", ws, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    return ws


def run(workspace, fix_proposal, diff):
    proposal = fix_proposal.model_copy(update={"unified_diff": diff})
    return {c.name: c for c in Sandbox(LocalExecutor(), timeout_s=120).run_checks(workspace, proposal)}


def test_good_fix_passes_all_sandbox_checks(workspace, fix_proposal):
    checks = run(workspace, fix_proposal, fix_proposal.unified_diff)
    assert [c.status for c in checks.values()] == [CheckStatus.PASSED] * 4, checks
    assert "conn.execute(query, (name,))" in (workspace / "app/db.py").read_text()


def test_diff_that_does_not_apply(workspace, fix_proposal):
    diff = fix_proposal.unified_diff.replace("def find_user(conn, name):", "def find_user(db, name):")
    checks = run(workspace, fix_proposal, diff)
    assert checks[CheckName.SANDBOX_APPLY].status is CheckStatus.FAILED
    assert CheckName.TESTS not in checks


def test_fix_that_breaks_regression_tests(workspace, fix_proposal):
    diff = HEADER + FIND_USER + \
        "+    query = \"SELECT id, name, email FROM users WHERE email = ?\"\n" \
        "+    row = conn.execute(query, (name,)).fetchone()\n" \
        "     return dict(row) if row else None\n"
    checks = run(workspace, fix_proposal, diff)
    assert checks[CheckName.TESTS].status is CheckStatus.FAILED
    assert "test_user_found" in checks[CheckName.TESTS].details


def test_fix_with_syntax_error(workspace, fix_proposal):
    diff = HEADER + FIND_USER + \
        "+    query = \"SELECT id, name, email FROM users WHERE name = ?\n" \
        "+    row = conn.execute(query, (name,)).fetchone()\n" \
        "     return dict(row) if row else None\n"
    checks = run(workspace, fix_proposal, diff)
    assert checks[CheckName.COMPILE].status is CheckStatus.FAILED


def test_fix_adding_ruff_violation(workspace, fix_proposal):
    diff = HEADER + "@@ -1,3 +1,4 @@\n+import os\n import sqlite3\n \n SCHEMA = \"\"\"\n"
    checks = run(workspace, fix_proposal, diff)
    assert checks[CheckName.RUFF].status is CheckStatus.FAILED
    assert "F401" in checks[CheckName.RUFF].details


def test_unavailable_executor_is_error(workspace, fix_proposal):
    class Down(LocalExecutor):
        name = "docker"

        def available(self):
            return False, "docker executable not found"

    proposal = fix_proposal
    checks = Sandbox(Down()).run_checks(workspace, proposal)
    assert checks[0].status is CheckStatus.ERROR
