"""Sandbox checks: apply diff, compile, Ruff and regression tests.

`LocalExecutor` runs commands on this machine with the current user's permissions.
Use it only with trusted repositories. GitHub's CodeQL then verifies the pushed fix.
"""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Parse Ruff's JSON output.
import json
# Read the host environment.
import os
# Recognise names of credentials.
import re
# Find executables (git) on PATH.
import shutil
# Run external commands.
import subprocess
# Path to the current Python interpreter.
import sys
# Measure how long each check takes.
import time
# Parse pytest's JUnit XML report.
import xml.etree.ElementTree as ET
# Count Ruff violations per (file, rule).
from collections import Counter
# Simple container for test counts.
from dataclasses import dataclass, field
# Filesystem paths.
from pathlib import Path
# Describe the executor interface.
from typing import Protocol

# Contracts used for input and output.
from securefix.schemas import CheckName, CheckResult, CheckStatus, FixProposal
# Reuse the diff parser and the removed-definition check.
from securefix.validation.policy import parse_unified_diff, removed_definitions, with_crlf

# Folder inside the workspace for SecureFix files (diff and reports).
STATE_DIR = ".securefix"
# Git command that ignores folder ownership and leaves line endings alone.
GIT = ["git", "-c", "safe.directory=*", "-c", "core.autocrlf=false", "-c", "core.eol=lf"]
# Order of the sandbox checks.
STAGES = (CheckName.SANDBOX_APPLY, CheckName.COMPILE, CheckName.RUFF, CheckName.TESTS)

# The only host variables a sandbox command may receive.
WINDOWS_ENV = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP",
               "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS",
               "PROCESSOR_ARCHITECTURE")
LINUX_ENV = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TZ")
# Names that look like credentials.
_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH", re.I)


# Build the child environment from an explicit allowlist.
def sandbox_env(environ=None, windows: bool | None = None) -> dict[str, str]:
    environ = os.environ if environ is None else environ
    windows = os.name == "nt" if windows is None else windows
    # Windows variable names are case-insensitive.
    source = {(k.upper() if windows else k): v for k, v in environ.items()}
    # Values of credentials present on the host.
    secrets = [v for k, v in source.items() if _SECRET_NAME.search(k) and len(v) >= 8]
    env = {name: source[name] for name in (WINDOWS_ENV if windows else LINUX_ENV)
           if name in source and not any(secret in source[name] for secret in secrets)}
    # Keep bytecode out of the workspace.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# Interface for "something that runs a command in the workspace".
class Executor(Protocol):
    # Short name.
    name: str

    # Return (True, "") if usable, otherwise (False, reason).
    def available(self) -> tuple[bool, str]: ...

    # Run one command in the workspace and return the finished process.
    def run(self, cmd: list[str], workdir: Path, network: bool, timeout_s: int) -> subprocess.CompletedProcess: ...


# Runs sandbox commands directly on this machine.
class LocalExecutor:
    """Runs target code as the current user. Use only with trusted repositories."""

    # Executor name.
    name = "local"

    # Only git is required locally.
    def available(self) -> tuple[bool, str]:
        # Usable if git is on PATH.
        return (True, "") if shutil.which("git") else (False, "git executable not found")

    # Run one command in the workspace folder on the host.
    def run(self, cmd, workdir, network, timeout_s):
        # Use the current interpreter (the venv) instead of whatever "python" is on PATH.
        if cmd and cmd[0] == "python":
            # Replace "python" with the full interpreter path.
            cmd = [sys.executable, *cmd[1:]]
        # Run the command and capture its output.
        return subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              # Target code must never see the GitHub token or the OpenAI key.
                              env=sandbox_env(), timeout=timeout_s)


# Test totals from one pytest run.
@dataclass
class TestCounts:
    total: int  # tests collected
    passed: int  # tests passed
    failed: int  # failures + errors
    outcomes: dict[str, str] = field(default_factory=dict)  # "class::name" -> passed/failed/error/skipped


# Combined stdout + stderr of a process, trimmed to the last `limit` characters.
def _output(proc: subprocess.CompletedProcess, limit: int = 1500) -> str:
    # Join both streams (either may be None).
    text = (proc.stdout or "") + (proc.stderr or "")
    # Keep the end, where errors usually are.
    return text.strip()[-limit:]


# Read a pytest JUnit XML report; returns None if pytest did not write one.
def _parse_junit(path: Path) -> TestCounts | None:
    # No report means pytest crashed or found nothing.
    if not path.exists():
        # Signal "no report".
        return None
    # Root element of the XML.
    root = ET.parse(path).getroot()
    # The root is either one <testsuite> or a <testsuites> wrapper.
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    # Total tests.
    total = sum(int(s.get("tests", 0)) for s in suites)
    # Failures plus errors.
    failed = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    # Skipped tests.
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    # Outcome of each individual test.
    outcomes: dict[str, str] = {}
    for case in root.iter("testcase"):
        key = f"{case.get('classname', '')}::{case.get('name', '')}"
        tags = {child.tag for child in case}
        result = next((r for tag, r in (("error", "error"), ("failure", "failed"), ("skipped", "skipped"))
                       if tag in tags), "passed")
        # A teardown error can repeat a test; keep the worst outcome.
        if outcomes.get(key, "passed") == "passed":
            outcomes[key] = result
    # Passed = total minus failed minus skipped.
    return TestCounts(total=total, passed=total - failed - skipped, failed=failed, outcomes=outcomes)


# Runs checks 2-5 (sandbox_apply, compile, ruff, tests) for one fix.
class Sandbox:
    # Choose the executor and a per-command timeout.
    def __init__(self, executor: Executor, timeout_s: int = 600):
        # Executor used for every command.
        self.executor = executor
        # Max seconds per command.
        self.timeout_s = timeout_s

    # Apply the fix in `workspace` and run the checks; stops at the first check that does not pass.
    def run_checks(self, workspace: Path, proposal: FixProposal) -> list[CheckResult]:
        """Run sandbox_apply, compile, ruff, tests in order; stop at the first FAILED/ERROR."""
        # Make sure the executor can run.
        ok, why = self.executor.available()
        # Missing tools: infrastructure error, not the fix's fault.
        if not ok:
            # ERROR routes the alert to human review without using an attempt.
            return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                details=f"sandbox unavailable ({self.executor.name}): {why}")]

        # SecureFix folder inside the workspace.
        state = workspace / STATE_DIR
        # Create it if needed.
        state.mkdir(exist_ok=True)
        # Files touched by the diff.
        changed = [c.path for c in parse_unified_diff(proposal.unified_diff)]
        # Match each file's own line endings.
        crlf = set()
        for p in changed:
            raw = (workspace / p).read_bytes() if (workspace / p).is_file() else b""
            if b"\r\n" in raw and raw.count(b"\n") == raw.count(b"\r\n"):
                crlf.add(p)
        (state / "fix.diff").write_bytes(with_crlf(proposal.unified_diff, crlf).encode("utf-8"))
        # Python files among them (compile and Ruff only apply to these).
        py_files = [p for p in changed if p.endswith(".py")]

        # Results collected so far, kept even after a timeout.
        results: list[CheckResult] = []
        # A command that runs too long becomes an infrastructure error.
        try:
            # Run all checks.
            self._run(workspace, py_files, results)
        # Some command exceeded the timeout.
        except subprocess.TimeoutExpired as exc:
            # The first unfinished stage is the one that timed out.
            done = {r.name for r in results}
            stage = next((s for s in STAGES if s not in done), CheckName.TESTS)
            # ERROR routes the alert to human review.
            results.append(CheckResult(name=stage, status=CheckStatus.ERROR,
                                       details=f"sandbox timeout after {self.timeout_s}s: {exc.cmd}"))
        return results

    # Run one command through the executor.
    def _exec(self, workspace: Path, cmd: list[str], network: bool = False) -> subprocess.CompletedProcess:
        # Network is off unless explicitly requested.
        return self.executor.run(cmd, workspace, network, self.timeout_s)

    # The actual check sequence.
    def _run(self, ws: Path, py_files: list[str], results: list[CheckResult]) -> list[CheckResult]:
        # Setup (not a check): an isolated git index for `git apply`.
        t0 = time.monotonic()
        # Make the workspace its own git repo so `git apply` uses paths relative to it.
        if not (ws / ".git").exists():
            # Create an empty repo.
            self._exec(ws, [*GIT, "init", "-q"])

        # Source before the fix, for the removed-definition check.
        originals = {p: (ws / p).read_bytes() for p in py_files if (ws / p).is_file()}
        # Ruff violations BEFORE the fix (only files that exist at base).
        base_ruff = self._ruff(ws, [p for p in py_files if (ws / p).exists()])
        # Test results BEFORE the fix.
        base_tests = self._pytest(ws, "base.xml")

        # 1. Apply (-C1: at least 1 context line must match on each side; LLMs often get outer context wrong).
        apply = [*GIT, "apply", "-C1", "--whitespace=nowarn"]
        # Dry run first.
        check = self._exec(ws, [*apply, "--check", f"{STATE_DIR}/fix.diff"])
        # Dry run worked, so apply for real.
        if check.returncode == 0:
            # Apply the diff to the files.
            check = self._exec(ws, [*apply, f"{STATE_DIR}/fix.diff"])
        # Record the sandbox_apply result.
        results.append(self._result(CheckName.SANDBOX_APPLY, check.returncode == 0, t0,
                                    # Success message.
                                    "diff applied cleanly" if check.returncode == 0
                                    # Failure message with git's error output.
                                    else f"git apply failed: {_output(check)}"))
        # Stop if the diff did not apply.
        if check.returncode != 0:
            # Later checks cannot run.
            return results

        # 2. Compile
        t0 = time.monotonic()
        # Only Python files can be compiled.
        if py_files:
            # Byte-compile each changed file (catches syntax errors).
            proc = self._exec(ws, ["python", "-m", "py_compile", *py_files])
            # Record the compile result.
            results.append(self._result(CheckName.COMPILE, proc.returncode == 0, t0,
                                        # Success message.
                                        f"py_compile ok: {py_files}" if proc.returncode == 0
                                        # Failure message with the compiler error.
                                        else f"compile error: {_output(proc)}"))
            # Stop on a syntax error.
            if proc.returncode != 0:
                # Later checks are pointless.
                return results
            # Functions, classes or routes the fix deleted.
            t1 = time.monotonic()
            removed = [f"{p}: {d}" for p, src in originals.items()
                       for d in removed_definitions(src, (ws / p).read_bytes())]
            if removed:
                # Replaces the earlier policy result in the runner.
                results.append(self._result(CheckName.POLICY, False, t1, "fix removes: " + "; ".join(removed)))
                return results
        # No Python files changed.
        else:
            # Record SKIPPED (the overall result will not be PASSED; Python-only scope).
            results.append(CheckResult(name=CheckName.COMPILE, status=CheckStatus.SKIPPED,
                                       details="no Python files changed"))

        # 3. Ruff: only new violations in changed files fail.
        t0 = time.monotonic()
        # Only Python files are linted.
        if py_files:
            # Ruff violations AFTER the fix.
            details: dict[tuple[str, str], list[str]] = {}
            after_ruff = self._ruff(ws, py_files, details)
            # Ruff did not return parseable output.
            if base_ruff is None or after_ruff is None:
                # Infrastructure error.
                results.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.ERROR,
                                           details="ruff failed to run or did not produce valid JSON output",
                                           duration_s=round(time.monotonic() - t0, 2)))
                # Stop here.
                return results
            # Violations that exist after but not before (Counter subtraction keeps only increases).
            new = after_ruff - base_ruff
            # Record the Ruff result.
            results.append(self._result(
                # PASSED only if nothing new appeared.
                CheckName.RUFF, not new, t0,
                # Success message.
                "no new violations" if not new
                # Failure message listing file, rule, count, line and message.
                else "new violations: " + ", ".join(f"{f} {code} x{n} ({'; '.join(details.get((f, code), [])[:3])})"
                                                    for (f, code), n in new.items())))
            # Stop on new violations.
            if new:
                # Later checks are skipped.
                return results
        # No Python files changed.
        else:
            # Ruff SKIPPED is allowed in this case.
            results.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.SKIPPED,
                                       details="no Python files changed"))

        # 4. Regression tests
        t0 = time.monotonic()
        # Test results AFTER the fix, plus the process for error output.
        after_tests, after_proc = self._pytest_with_proc(ws, "after.xml")
        # The repository has no tests at all.
        if base_tests is None or base_tests.passed == 0:
            # Cannot prove no regression: infrastructure error, a human decides.
            results.append(CheckResult(name=CheckName.TESTS, status=CheckStatus.ERROR,
                                       details="no passing regression tests at the base commit; "
                                               # Most common cause in local mode.
                                               "check that the repository's dependencies are installed",
                                       duration_s=round(time.monotonic() - t0, 2)))
            # Stop here.
            return results
        # Pytest crashed after the fix (e.g. import error caused by the fix).
        if after_tests is None:
            # That is the fix's fault: FAILED.
            results.append(self._result(CheckName.TESTS, False, t0,
                                        f"pytest produced no report: {_output(after_proc)}"))
            # Stop here.
            return results
        # Tests that passed before and no longer do.
        broken = [f"{name} ({after_tests.outcomes.get(name, 'missing')})"
                  for name, outcome in base_tests.outcomes.items()
                  if outcome == "passed" and after_tests.outcomes.get(name) != "passed"]
        # No regressions per test and overall.
        passed = (not broken and after_tests.failed <= base_tests.failed
                  and after_tests.passed >= base_tests.passed)
        # Before/after summary.
        summary = (f"{after_tests.passed} passed, {after_tests.failed} failed "
                   f"(base: {base_tests.passed} passed, {base_tests.failed} failed)")
        if broken:
            summary += f"; no longer passing: {', '.join(broken[:10])}"
        # Record the tests result (include pytest output on failure for the Fix Agent).
        results.append(self._result(CheckName.TESTS, passed, t0,
                                    summary if passed else f"{summary}\n{_output(after_proc)}"))
        # All sandbox checks done.
        return results

    # Run Ruff on `files` and count violations per (file, rule); None if Ruff output is unreadable.
    def _ruff(self, ws: Path, files: list[str], details: dict | None = None) -> Counter | None:
        # Nothing to lint.
        if not files:
            # Empty count.
            return Counter()
        # JSON output; --exit-zero so violations do not count as a crash.
        proc = self._exec(ws, ["python", "-m", "ruff", "check", "--no-cache", "--exit-zero",
                               "--output-format", "json", *files])
        # With --exit-zero any failure exit, or no output, is an execution error.
        if proc.returncode != 0 or not (proc.stdout or "").strip():
            return None
        # Parse Ruff's output.
        try:
            # List of violation objects.
            items = json.loads(proc.stdout)
        # Not JSON.
        except json.JSONDecodeError:
            # Signal "unreadable".
            return None
        if not isinstance(items, list) or not all(isinstance(i, dict) and isinstance(i.get("filename"), str)
                                                  for i in items):
            return None
        # (file, rule) -> count.
        counts: Counter = Counter()
        # Count each violation.
        for item in items:
            # Absolute path from Ruff, normalised to forward slashes.
            name = item["filename"].replace("\\", "/")
            # Map it back to the repo-relative path we passed in, matching whole path components.
            rel = next((f for f in sorted(files, key=len, reverse=True) if name == f or name.endswith("/" + f)),
                       name)
            # Rule code, or "syntax" for parse errors (which have no code).
            key = (rel, item.get("code") or "syntax")
            counts[key] += 1
            if details is not None:
                where = item.get("location") if isinstance(item.get("location"), dict) else {}
                details.setdefault(key, []).append(f"line {where.get('row', '?')}: {item.get('message', '')}")
        # Return the counts.
        return counts

    # Run pytest and return only the counts.
    def _pytest(self, ws: Path, report: str) -> TestCounts | None:
        # Discard the process object.
        return self._pytest_with_proc(ws, report)[0]

    # Run pytest with a JUnit report; return (counts or None, process).
    def _pytest_with_proc(self, ws: Path, report: str):
        # Report file location.
        path = ws / STATE_DIR / report
        # Remove an old report so we never read stale results.
        path.unlink(missing_ok=True)
        # Quiet run, no cache folder, JUnit XML report.
        proc = self._exec(ws, ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               f"--junitxml={STATE_DIR}/{report}"])
        # Parse the report and return it with the process.
        return _parse_junit(path), proc

    # Build a PASSED/FAILED CheckResult with the elapsed time since t0.
    @staticmethod
    def _result(name: CheckName, ok: bool, t0: float, details: str) -> CheckResult:
        # PASSED if ok, otherwise FAILED.
        return CheckResult(name=name, status=CheckStatus.PASSED if ok else CheckStatus.FAILED,
                           details=details, duration_s=round(time.monotonic() - t0, 2))
