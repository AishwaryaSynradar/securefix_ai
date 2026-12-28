"""Policy check: allowed files, diff size and no security-check suppression."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from securefix.schemas import CheckName, CheckResult, CheckStatus, FixProposal

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

SUPPRESSION_PATTERNS = [
    re.compile(r"#\s*nosec", re.I),
    re.compile(r"#\s*noqa", re.I),
    re.compile(r"\blgtm\b", re.I),
    re.compile(r"codeql\s*\[", re.I),
    re.compile(r"#\s*type:\s*ignore", re.I),
]

PROTECTED_PATHS = [
    re.compile(r"^\.github/"),
    re.compile(r"codeql", re.I),
    re.compile(r"(^|/)tests?/"),
    re.compile(r"(^|/)test_[^/]*\.py$"),
    re.compile(r"(^|/)[^/]*_test\.py$"),
    re.compile(r"(^|/)conftest\.py$"),
    re.compile(r"(^|/)(ruff|\.ruff)\.toml$|(^|/)setup\.cfg$|(^|/)pyproject\.toml$"),
]


class DiffError(ValueError):
    pass


@dataclass
class FileChange:
    path: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    new_file: bool = False
    deleted: bool = False


def _strip(path: str) -> str:
    path = path.split("\t")[0].strip()
    return path[2:] if path[:2] in ("a/", "b/") else path


def parse_unified_diff(diff: str) -> list[FileChange]:
    changes: list[FileChange] = []
    lines = diff.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            old, new = _strip(line[4:]), _strip(lines[i + 1][4:])
            current = FileChange(
                path=old if new == "/dev/null" else new,
                new_file=old == "/dev/null",
                deleted=new == "/dev/null",
            )
            changes.append(current)
            i += 2
            continue
        match = _HUNK.match(line)
        if match:
            if not changes:
                raise DiffError("hunk before file header")
            old_left = int(match.group(2) or 1)
            new_left = int(match.group(4) or 1)
            i += 1
            while (old_left > 0 or new_left > 0) and i < len(lines):
                body = lines[i]
                if body.startswith("+"):
                    changes[-1].added.append(body[1:])
                    new_left -= 1
                elif body.startswith("-"):
                    changes[-1].removed.append(body[1:])
                    old_left -= 1
                elif body.startswith(" ") or body == "":
                    old_left -= 1
                    new_left -= 1
                elif not body.startswith("\\"):
                    raise DiffError(f"unexpected line in hunk: {body!r}")
                i += 1
            if old_left > 0 or new_left > 0:
                raise DiffError("hunk shorter than its header says")
            continue
        i += 1
    if not changes:
        raise DiffError("no file headers found")
    if not any(c.added or c.removed for c in changes):
        raise DiffError("diff contains no changes")
    return changes


def check_policy(
    proposal: FixProposal,
    allowed_files: list[str],
    max_files: int,
    max_changed_lines: int,
) -> CheckResult:
    start = time.monotonic()
    violations: list[str] = []
    try:
        changes = parse_unified_diff(proposal.unified_diff)
    except DiffError as exc:
        changes = []
        violations.append(f"malformed diff: {exc}")

    paths = [c.path for c in changes]
    if changes and sorted(paths) != sorted(proposal.files_changed):
        violations.append(f"files_changed {proposal.files_changed} does not match diff {paths}")
    for path in paths:
        if path not in allowed_files:
            violations.append(f"{path} is not in allowed_files {allowed_files}")
        if any(p.search(path) for p in PROTECTED_PATHS):
            violations.append(f"{path} is a protected path (CI, CodeQL config, tests or lint config)")
    for change in changes:
        if change.deleted:
            violations.append(f"{change.path} would be deleted")
        for added in change.added:
            if any(p.search(added) for p in SUPPRESSION_PATTERNS):
                violations.append(f"suppression comment added in {change.path}: {added.strip()!r}")

    changed_lines = sum(len(c.added) + len(c.removed) for c in changes)
    if len(changes) > max_files:
        violations.append(f"{len(changes)} files changed, limit is {max_files}")
    if changed_lines > max_changed_lines:
        violations.append(f"{changed_lines} changed lines, limit is {max_changed_lines}")

    duration = round(time.monotonic() - start, 3)
    if violations:
        return CheckResult(name=CheckName.POLICY, status=CheckStatus.FAILED,
                           details="; ".join(violations), duration_s=duration)
    return CheckResult(
        name=CheckName.POLICY, status=CheckStatus.PASSED, duration_s=duration,
        details=f"{len(changes)} file(s), {changed_lines} changed lines, no suppressions",
    )
