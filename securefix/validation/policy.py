"""Policy check: allowed files, diff size and no security-check suppression."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Regular expressions for diff parsing and rule matching.
import re
# Measure how long the check takes.
import time
# Simple data container for one file's changes.
from dataclasses import dataclass, field

# Contracts used for input and output.
from securefix.schemas import CheckName, CheckResult, CheckStatus, FixProposal

# Matches a hunk header like "@@ -17,4 +17,4 @@" (line counts are optional and default to 1).
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# Added lines matching any of these hide findings instead of fixing them, so they are forbidden.
SUPPRESSION_PATTERNS = [
    re.compile(r"#\s*nosec", re.I),  # Bandit suppression
    re.compile(r"#\s*noqa", re.I),  # linter suppression
    re.compile(r"\blgtm\b", re.I),  # legacy LGTM/CodeQL suppression
    re.compile(r"codeql\s*\[", re.I),  # CodeQL inline suppression, e.g. codeql[py/sql-injection]
    re.compile(r"#\s*type:\s*ignore", re.I),  # type checker suppression
]

# The Fix Agent must never change these paths (CI, scanner config, tests, lint config).
PROTECTED_PATHS = [
    re.compile(r"^\.github/"),  # GitHub workflows, including the CodeQL workflow
    re.compile(r"codeql", re.I),  # any CodeQL config file or folder
    re.compile(r"(^|/)tests?/"),  # test folders
    re.compile(r"(^|/)test_[^/]*\.py$"),  # test files named test_*.py
    re.compile(r"(^|/)[^/]*_test\.py$"),  # test files named *_test.py
    re.compile(r"(^|/)conftest\.py$"),  # pytest configuration
    re.compile(r"(^|/)(ruff|\.ruff)\.toml$|(^|/)setup\.cfg$|(^|/)pyproject\.toml$"),  # lint/tool config
]


# Raised when a diff cannot be parsed.
class DiffError(ValueError):
    # No extra behaviour; the class name is the signal.
    pass


# Changes to one file in a unified diff.
@dataclass
class FileChange:
    path: str  # repository-relative path
    added: list[str] = field(default_factory=list)  # added lines (without the leading "+")
    removed: list[str] = field(default_factory=list)  # removed lines (without the leading "-")
    new_file: bool = False  # True if the file is created
    deleted: bool = False  # True if the file is deleted


# Clean a path from a "---" or "+++" header: drop timestamps and the a/ or b/ prefix.
def _strip(path: str) -> str:
    # Some diff tools append a tab and a timestamp; keep only the path.
    path = path.split("\t")[0].strip()
    # Remove the a/ or b/ prefix used by git diffs.
    return path[2:] if path[:2] in ("a/", "b/") else path


# Parse a unified diff into one FileChange per file; raises DiffError if malformed.
def parse_unified_diff(diff: str) -> list[FileChange]:
    # Parsed files.
    changes: list[FileChange] = []
    # Diff split into lines.
    lines = diff.splitlines()
    # Current line index.
    i = 0
    # Walk through the diff.
    while i < len(lines):
        # Current line.
        line = lines[i]
        # A file header is a "--- old" line followed by a "+++ new" line.
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            # Old and new paths.
            old, new = _strip(line[4:]), _strip(lines[i + 1][4:])
            # Start a new file entry.
            current = FileChange(
                # Use the old path when the file is deleted, otherwise the new path.
                path=old if new == "/dev/null" else new,
                # /dev/null as the old path means a new file.
                new_file=old == "/dev/null",
                # /dev/null as the new path means a deleted file.
                deleted=new == "/dev/null",
            )
            # Add it to the result.
            changes.append(current)
            # Skip both header lines.
            i += 2
            # Continue with the next line.
            continue
        # Check for a hunk header.
        match = _HUNK.match(line)
        # Start of a hunk.
        if match:
            # A hunk must belong to a file.
            if not changes:
                # Malformed diff.
                raise DiffError("hunk before file header")
            # Old-side lines still expected in this hunk.
            old_left = int(match.group(2) or 1)
            # New-side lines still expected in this hunk.
            new_left = int(match.group(4) or 1)
            # Move to the first body line.
            i += 1
            # Read body lines until both counts are used up.
            while (old_left > 0 or new_left > 0) and i < len(lines):
                # Current body line.
                body = lines[i]
                # Added line.
                if body.startswith("+"):
                    # Store it without the "+".
                    changes[-1].added.append(body[1:])
                    # It only counts on the new side.
                    new_left -= 1
                # Removed line.
                elif body.startswith("-"):
                    # Store it without the "-".
                    changes[-1].removed.append(body[1:])
                    # It only counts on the old side.
                    old_left -= 1
                # Context line (some tools drop the space on empty lines).
                elif body.startswith(" ") or body == "":
                    # Counts on the old side.
                    old_left -= 1
                    # And on the new side.
                    new_left -= 1
                # Anything except "\ No newline at end of file" is invalid here.
                elif not body.startswith("\\"):
                    # Malformed hunk.
                    raise DiffError(f"unexpected line in hunk: {body!r}")
                # Next body line.
                i += 1
            # The diff ended before the hunk was complete.
            if old_left > 0 or new_left > 0:
                # Malformed hunk.
                raise DiffError("hunk shorter than its header says")
            # Continue after the hunk.
            continue
        # Any other line (e.g. "diff --git" or "index") is ignored.
        i += 1
    # No file headers at all.
    if not changes:
        # Not a diff.
        raise DiffError("no file headers found")
    # Headers but no added or removed lines.
    if not any(c.added or c.removed for c in changes):
        # Empty diff.
        raise DiffError("diff contains no changes")
    # Return the parsed files.
    return changes


# Check a proposed fix against the policy rules; returns one CheckResult.
def check_policy(
    proposal: FixProposal,  # the Fix Agent's proposal
    allowed_files: list[str],  # files the Review Agent allowed
    max_files: int,  # max number of changed files
    max_changed_lines: int,  # max added + removed lines
) -> CheckResult:
    # Start timer.
    start = time.monotonic()
    # Every rule violation found.
    violations: list[str] = []
    # Parse the diff first.
    try:
        # Parsed files.
        changes = parse_unified_diff(proposal.unified_diff)
    # Unparseable diff.
    except DiffError as exc:
        # Nothing else can be checked.
        changes = []
        # Record the reason.
        violations.append(f"malformed diff: {exc}")

    # Files actually touched by the diff.
    paths = [c.path for c in changes]
    # The agent's declared file list must match the diff exactly.
    if changes and sorted(paths) != sorted(proposal.files_changed):
        # Record the mismatch.
        violations.append(f"files_changed {proposal.files_changed} does not match diff {paths}")
    # Check every touched file.
    for path in paths:
        # Only files allowed by the Review Agent may change.
        if path not in allowed_files:
            # Record the violation.
            violations.append(f"{path} is not in allowed_files {allowed_files}")
        # Protected files may never change.
        if any(p.search(path) for p in PROTECTED_PATHS):
            # Record the violation.
            violations.append(f"{path} is a protected path (CI, CodeQL config, tests or lint config)")
    # Check every file's changes.
    for change in changes:
        # Deleting a file is never an acceptable fix.
        if change.deleted:
            # Record the violation.
            violations.append(f"{change.path} would be deleted")
        # Check every added line.
        for added in change.added:
            # Added suppression comments hide the finding instead of fixing it.
            if any(p.search(added) for p in SUPPRESSION_PATTERNS):
                # Record the violation with the offending line.
                violations.append(f"suppression comment added in {change.path}: {added.strip()!r}")

    # Total added + removed lines.
    changed_lines = sum(len(c.added) + len(c.removed) for c in changes)
    # Too many files for a minimal fix.
    if len(changes) > max_files:
        # Record the violation.
        violations.append(f"{len(changes)} files changed, limit is {max_files}")
    # Too many lines for a minimal fix.
    if changed_lines > max_changed_lines:
        # Record the violation.
        violations.append(f"{changed_lines} changed lines, limit is {max_changed_lines}")

    # Elapsed time in seconds.
    duration = round(time.monotonic() - start, 3)
    # Any violation fails the check.
    if violations:
        # FAILED with all violations listed (this text is sent back to the Fix Agent).
        return CheckResult(name=CheckName.POLICY, status=CheckStatus.FAILED,
                           details="; ".join(violations), duration_s=duration)
    # No violations.
    return CheckResult(
        # PASSED with a short summary.
        name=CheckName.POLICY, status=CheckStatus.PASSED, duration_s=duration,
        # Summary of what was checked.
        details=f"{len(changes)} file(s), {changed_lines} changed lines, no suppressions",
    )
