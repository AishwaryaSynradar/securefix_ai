import shutil
import subprocess

import pytest

from securefix.schemas import CheckStatus
from securefix.validation.policy import DiffError, check_policy, normalize_diff, parse_unified_diff

# app_vuln.py from the live target repository (lines 1-25).
APP_VULN = (
    "import os\nimport sqlite3\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n"
    '@app.route("/run")\ndef run_cmd():\n'
    "    # Triggers CodeQL command-injection query: unsanitized input passed to shell\n"
    '    cmd = request.args.get("cmd", "ls")\n    return os.popen(cmd).read()\n\n'
    '@app.route("/search")\ndef search_user():\n'
    "    # Triggers CodeQL SQL-injection query: string concatenation in SQL query\n"
    '    name = request.args.get("name", "")\n    conn = sqlite3.connect("app.db")\n    cur = conn.cursor()\n'
    "    cur.execute(\"SELECT id, name FROM users WHERE name = '\" + name + \"'\")\n"
    "    rows = cur.fetchall()\n    conn.close()\n    return str(rows)\n\n"
    'if __name__ == "__main__":\n    app.run(host="0.0.0.0", port=5000)\n'
)

# Real Fix Agent output from a live run: header says 7 lines, body has 6, blank context line has spaces.
MISCOUNTED = (
    "--- a/app_vuln.py\n+++ b/app_vuln.py\n@@ -10,7 +10,7 @@\n"
    '     cmd = request.args.get("cmd", "ls")\n'
    "-    return os.popen(cmd).read()\n"
    '+    return os.popen("ls" if cmd == "ls" else "echo Invalid command").read()\n'
    "     \n"
    ' @app.route("/search")\n'
    " def search_user():\n"
    "     # Triggers CodeQL SQL-injection query: string concatenation in SQL query"
)

ALLOWED = ["app/db.py"]


def make_diff(path="app/db.py", added=('    query = "SELECT 1 WHERE name = ?"',), removed=("    query = f'{name}'",)):
    body = "".join(f"-{r}\n" for r in removed) + "".join(f"+{a}\n" for a in added)
    return (f"--- a/{path}\n+++ b/{path}\n@@ -17,{len(removed) + 1} +17,{len(added) + 1} @@\n"
            f" def find_user(conn, name):\n{body}")


def proposal_with(fix_proposal, diff, files=None):
    return fix_proposal.model_copy(update={"unified_diff": diff, "files_changed": files or ["app/db.py"]})


def test_parse_example_diff(fix_proposal):
    changes = parse_unified_diff(fix_proposal.unified_diff)
    assert [c.path for c in changes] == ["app/db.py"]
    assert len(changes[0].added) == 2 and len(changes[0].removed) == 2


@pytest.mark.parametrize("diff", ["", "just text\n", "--- a/x.py\n+++ b/x.py\n@@ -1,3 +1,3 @@\n x\n"])
def test_parse_rejects_malformed(diff):
    with pytest.raises(DiffError):
        parse_unified_diff(diff)


def test_normalize_fixes_miscounted_header():
    with pytest.raises(DiffError):
        parse_unified_diff(MISCOUNTED)
    fixed = normalize_diff(MISCOUNTED)
    assert "@@ -10,6 +10,6 @@" in fixed and fixed.endswith("\n")
    assert "\n \n" in fixed and "\n     \n" not in fixed
    changes = parse_unified_diff(fixed)
    assert len(changes[0].added) == 1 and len(changes[0].removed) == 1


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_normalized_live_diff_applies_with_git(tmp_path):
    (tmp_path / "app_vuln.py").write_bytes(APP_VULN.encode())
    (tmp_path / "fix.diff").write_bytes(normalize_diff(MISCOUNTED).encode())
    proc = subprocess.run(["git", "apply", "fix.diff"], cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert 'os.popen("ls" if cmd == "ls"' in (tmp_path / "app_vuln.py").read_text()


def test_normalize_keeps_lines_and_multiple_hunks():
    diff = ("--- a/x.py\n+++ b/x.py\n@@ -1,9 +1,9 @@ def a():\n a\n-b\n+c\n\n"
            "@@ -20,1 +20,5 @@\n d\n+e\n")
    fixed = normalize_diff(diff)
    assert "@@ -1,2 +1,2 @@ def a():" in fixed and "@@ -20,1 +20,2 @@" in fixed
    assert [line for line in fixed.splitlines() if line[:1] in "+-"] == ["--- a/x.py", "+++ b/x.py", "-b", "+c", "+e"]


def test_normalize_adds_missing_context_prefix_and_drops_edge_blanks():
    diff = ("--- a/x.py\n+++ b/x.py\n@@ -5,9 +5,9 @@\n\n \n def a():\n-    return 1\n+    return 2\n\n"
            "@app.route('/b')\n \n")
    fixed = normalize_diff(diff)
    assert fixed.splitlines()[2:] == ["@@ -7,4 +7,4 @@", " def a():", "-    return 1", "+    return 2", " ",
                                      " @app.route('/b')"]
    parse_unified_diff(fixed)


def test_normalize_leaves_correct_diff_unchanged(fix_proposal):
    assert normalize_diff(fix_proposal.unified_diff) == fix_proposal.unified_diff


def test_policy_passes_example(fix_proposal):
    result = check_policy(fix_proposal, ALLOWED, 3, 80)
    assert result.status is CheckStatus.PASSED, result.details


def test_policy_rejects_file_outside_allowed(fix_proposal):
    p = proposal_with(fix_proposal, make_diff("app/routes.py"), ["app/routes.py"])
    result = check_policy(p, ALLOWED, 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "not in allowed_files" in result.details


@pytest.mark.parametrize("comment", ["# nosec", "# noqa: S608", "# lgtm[py/sql-injection]",
                                     "# codeql[py/sql-injection]", "# type: ignore"])
def test_policy_rejects_suppression(fix_proposal, comment):
    p = proposal_with(fix_proposal, make_diff(added=(f"    query = f'{{name}}'  {comment}",)))
    result = check_policy(p, ALLOWED, 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "suppression" in result.details


@pytest.mark.parametrize("path", [".github/workflows/codeql.yml", "tests/test_app.py", "app/test_db.py",
                                  "conftest.py", "codeql-config.yml", "pyproject.toml"])
def test_policy_rejects_protected_paths(fix_proposal, path):
    p = proposal_with(fix_proposal, make_diff(path), [path])
    result = check_policy(p, [path], 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "protected path" in result.details


def test_policy_allows_source_file_with_codeql_in_name(fix_proposal):
    path = "codeql_test_vuln.py"
    result = check_policy(proposal_with(fix_proposal, make_diff(path), [path]), [path], 3, 80)
    assert result.status is CheckStatus.PASSED, result.details


def test_policy_rejects_large_diff(fix_proposal):
    p = proposal_with(fix_proposal, make_diff(added=tuple(f"    x{i} = {i}" for i in range(90))))
    result = check_policy(p, ALLOWED, 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "limit is 80" in result.details


def test_policy_rejects_files_changed_mismatch(fix_proposal):
    p = proposal_with(fix_proposal, fix_proposal.unified_diff, ["app/other.py"])
    result = check_policy(p, ALLOWED, 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "does not match diff" in result.details


def test_policy_rejects_file_deletion(fix_proposal):
    diff = "--- a/app/db.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-import sqlite3\n"
    result = check_policy(proposal_with(fix_proposal, diff), ALLOWED, 3, 80)
    assert result.status is CheckStatus.FAILED
    assert "deleted" in result.details
