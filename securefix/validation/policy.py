"""Policy check: allowed files, diff size and no security-check suppression."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Parse Python source.
import ast
# Regular expressions for diff parsing and rule matching.
import re
# Measure how long the check takes.
import time
# Simple data container for one file's changes.
from dataclasses import dataclass, field

# Contracts used for input and output.
from securefix.schemas import CheckName, CheckResult, CheckStatus, CodeSnippet, FixProposal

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
    re.compile(r"codeql[^/]*\.(ya?ml|qls?|qll)$", re.I),  # CodeQL config, query and suite files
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


# Repair common LLM diff mistakes (hunk counts, context prefixes, blank context lines). Added lines are kept as is.
def normalize_diff(diff: str) -> str:
    # Diff split into lines.
    lines = diff.splitlines()
    # Output lines.
    out: list[str] = []
    # Current line index.
    i = 0
    # Walk through the diff.
    while i < len(lines):
        # Check for a hunk header.
        match = _HUNK.match(lines[i])
        # Not a header: copy unchanged.
        if not match:
            # Keep the line.
            out.append(lines[i])
            # Next line.
            i += 1
            # Continue.
            continue
        # Body starts after the header.
        j = i + 1
        # The body ends at the next hunk header, file header or end of diff.
        while j < len(lines) and not (
            # Next hunk.
            _HUNK.match(lines[j])
            # Next file in "git diff" style.
            or lines[j].startswith("diff --git ")
            # Next file header pair.
            or (lines[j].startswith("--- ") and j + 1 < len(lines) and lines[j + 1].startswith("+++ "))
        ):
            # Still inside the body.
            j += 1
        # Cleaned body lines of this hunk.
        body: list[str] = []
        # Clean each line.
        for b in lines[i + 1:j]:
            # No diff prefix (LLMs often drop the space on context lines): treat it as context.
            if b and b[0] not in " +-\\":
                # Add the missing space.
                b = " " + b
            # Empty or whitespace-only context/removed line: make it truly blank so it matches the file.
            if b[:1] in ("", " ", "-") and not b[1:].strip():
                # Keep only the prefix (" " for empty lines).
                b = b[:1] or " "
            # Keep the line.
            body.append(b)
        # Blank context lines at the start anchor nothing and are often miscounted: drop them.
        lead = 0
        # Drop from the front.
        while body and body[0] == " ":
            # Remove one.
            body.pop(0)
            # The hunk now starts one line later.
            lead += 1
        # Same for blank context lines at the end (e.g. a blank line past the end of the file).
        while body and body[-1] == " ":
            # Remove one.
            body.pop()
        # Old side = context + removed lines.
        old = sum(1 for b in body if b[0] in " -")
        # New side = context + added lines.
        new = sum(1 for b in body if b[0] in " +")
        # Shift start lines past dropped leading lines.
        old_start, new_start = int(match.group(1)) + lead, int(match.group(3)) + lead
        # Keep any text after the closing "@@" (e.g. a function name).
        header = f"@@ -{old_start},{old} +{new_start},{new} @@{lines[i][match.end():]}"
        # Corrected header.
        out.append(header)
        # Unchanged body.
        out.extend(body)
        # Continue after the body.
        i = j
    # Rejoin with a final newline (git apply needs it).
    return "\n".join(out) + "\n"


# Check a proposed fix against the policy rules; returns one CheckResult.
_ROUTES = {"route", "get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket",
           "add_url_rule", "api_view"}


# Qualified names of functions, classes and routes in a Python module.
def _definitions(source: bytes) -> set[str]:
    found: set[str] = set()

    # Where a decorator or call names a route.
    def route(call: ast.Call) -> str | None:
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        if name not in _ROUTES:
            return None
        arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("rule", "path")), None)
        target = arg.value if isinstance(arg, ast.Constant) else ast.unparse(arg) if arg is not None else ""
        return f"route {target}".strip()

    def walk(node: ast.AST, scope: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                kind = "class" if isinstance(child, ast.ClassDef) else "function"
                qualified = scope + child.name
                found.add(f"{kind} {qualified}")
                for deco in child.decorator_list:
                    if isinstance(deco, ast.Call) and (r := route(deco)):
                        found.add(r)
                walk(child, qualified + ".")
                continue
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) \
                    and child.func.attr == "add_url_rule":
                found.add(route(child))
            walk(child, scope)

    walk(ast.parse(source), "")
    return found


# Definitions present before the fix and missing after it.
def removed_definitions(before: bytes, after: bytes) -> list[str]:
    try:
        old = _definitions(before)
    # Nothing reliable to compare with.
    except (SyntaxError, ValueError):
        return []
    return sorted(old - _definitions(after))


# Split a diff into {path: [(old_start, body_lines)]}.
def _hunks(diff: str) -> dict[str, list[tuple[int, list[str]]]]:
    out: dict[str, list[tuple[int, list[str]]]] = {}
    lines = diff.split("\n")
    i, current = 0, None
    while i < len(lines):
        line = lines[i]
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            old, new = _strip(line[4:]), _strip(lines[i + 1][4:])
            current = out.setdefault(old if new == "/dev/null" else new, [])
            i += 2
            continue
        match = _HUNK.match(line)
        if match and current is not None:
            old_left, new_left = int(match.group(2) or 1), int(match.group(4) or 1)
            # A zero-length old range names the line before the insertion.
            start = int(match.group(1)) + (old_left == 0)
            body = []
            i += 1
            while (old_left > 0 or new_left > 0) and i < len(lines):
                row = lines[i] or " "
                i += 1
                if row.startswith("\\"):
                    continue
                tag = row[0]
                if tag not in " +-":
                    raise DiffError(f"unexpected line in hunk: {row!r}")
                old_left -= tag in " -"
                new_left -= tag in " +"
                body.append(row)
            current.append((start, body))
            continue
        i += 1
    return out


# Each hunk's text per file, without diff markers.
def diff_text(diff: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for path, hunks in _hunks(diff).items():
        for _, body in hunks:
            out.setdefault(path, []).extend("\n".join(r[1:] for r in body if r[0] in side) for side in (" -", " +"))
    return out


# Give diff bodies CRLF endings for files stored with CRLF.
def with_crlf(diff: str, crlf_paths: set[str]) -> str:
    if not crlf_paths:
        return diff
    lines = diff.split("\n")
    i, path, left = 0, "", 0
    while i < len(lines):
        line = lines[i]
        if left > 0:
            if not line.startswith("\\"):
                left -= (line[:1] in ("", " ")) * 2 or 1
                if path in crlf_paths:
                    lines[i] = (line or " ") + "\r"
        elif line.startswith("+++ "):
            path = _strip(line[4:])
        elif match := _HUNK.match(line):
            # Context lines use up both sides.
            left = int(match.group(2) or 1) + int(match.group(4) or 1)
        i += 1
    return "\n".join(lines)


# Apply the diff to the original code windows and return the modified windows.
def reconstruct(snippets: list[CodeSnippet], diff: str) -> list[CodeSnippet]:
    parse_unified_diff(diff)
    out: list[CodeSnippet] = []
    for path, hunks in _hunks(diff).items():
        windows = sorted((s for s in snippets if s.path == path), key=lambda s: s.start_line)
        used, offset = 0, 0
        for window in windows:
            source = window.content.removesuffix("\n").split("\n")
            result: list[str] = []
            cursor = 0
            for start, body in hunks:
                inserts_after_end = start == window.end_line + 1 and all(r[0] == "+" for r in body)
                if not (window.start_line <= start <= window.end_line or inserts_after_end):
                    continue
                begin = start - window.start_line
                if begin < cursor:
                    raise DiffError(f"overlapping hunks in {path}")
                result += source[cursor:begin]
                cursor = begin
                for row in body:
                    tag, text = row[0], row[1:]
                    if tag in " -":
                        if cursor >= len(source) or source[cursor] != text:
                            raise DiffError(f"diff does not match {path} line {window.start_line + cursor}")
                        cursor += 1
                    if tag in " +":
                        result.append(text)
                used += 1
            result += source[cursor:]
            first = window.start_line + offset
            offset += len(result) - len(source)
            if result:
                out.append(CodeSnippet(path=path, start_line=first, end_line=first + len(result) - 1,
                                       content="\n".join(result) + "\n"))
        if used != len(hunks):
            raise DiffError(f"diff for {path} falls outside the available code")
    return out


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
