import pytest

from securefix.schemas import CheckStatus
from securefix.validation.policy import DiffError, check_policy, parse_unified_diff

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
