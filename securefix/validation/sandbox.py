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
from securefix.languages import SUPPORTED_SUFFIXES
from securefix.validation.adapters import (
    css_error, html_error, js_test_command, jsx_checker, lint_error_count, linter_command, php_test_command,
)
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

        # Results collected so far, kept even after a timeout.
        results: list[CheckResult] = []
        # A command that runs too long becomes an infrastructure error.
        try:
            # Run all checks.
            self._run(workspace, changed, results)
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

    def _by_suffix(self, files: list[str], *suffixes: str) -> list[str]:
        return [p for p in files if Path(p).suffix.lower() in suffixes]

    # The actual check sequence.
    def _run(self, ws: Path, changed: list[str], results: list[CheckResult]) -> list[CheckResult]:
        py_files = self._by_suffix(changed, ".py")
        js_files = self._by_suffix(changed, ".js")
        jsx_files = self._by_suffix(changed, ".jsx")
        php_files = self._by_suffix(changed, ".php")
        html_files = self._by_suffix(changed, ".html", ".htm")
        css_files = self._by_suffix(changed, ".css")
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
        base_tests, base_pytest = self._pytest_with_proc(ws, "base.xml") if py_files else (None, None)
        js_cmd = js_test_command(ws) if (js_files or jsx_files) else None
        base_npm = self._exec(ws, js_cmd) if js_cmd else None
        php_cmd = php_test_command(ws) if php_files else None
        base_php = self._exec(ws, php_cmd) if php_cmd else None
        base_lint = self._lint_counts(ws, js_files + jsx_files, php_files)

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
        compile_result = self._compile(ws, changed, py_files, js_files, jsx_files, php_files, html_files, css_files)
        results.append(CheckResult(name=CheckName.COMPILE, status=compile_result[0], details=compile_result[1],
                                   duration_s=round(time.monotonic() - t0, 2)))
        if compile_result[0] is not CheckStatus.PASSED:
            return results
        if py_files:
            t1 = time.monotonic()
            removed = [f"{p}: {d}" for p, src in originals.items()
                       for d in removed_definitions(src, (ws / p).read_bytes())]
            if removed:
                results.append(self._result(CheckName.POLICY, False, t1, "fix removes: " + "; ".join(removed)))
                return results

        # 3. Lint
        t0 = time.monotonic()
        lint = self._lint(ws, py_files, js_files + jsx_files, php_files, base_ruff, base_lint, t0)
        results.append(lint)
        if lint.status is not CheckStatus.PASSED and not (
                lint.status is CheckStatus.SKIPPED and not py_files):
            return results

        # 4. Regression tests
        t0 = time.monotonic()
        results.append(self._tests(ws, py_files, js_files, jsx_files, php_files,
                                   base_tests, base_npm, js_cmd, php_cmd, base_php, t0, base_pytest))
        return results

    def _compile(self, ws, changed, py_files, js_files, jsx_files, php_files, html_files, css_files):
        unsupported = [p for p in changed if Path(p).suffix.lower() not in SUPPORTED_SUFFIXES]
        if unsupported:
            return CheckStatus.FAILED, "unsupported file type: " + ", ".join(unsupported)
        notes = []
        if py_files:
            proc = self._exec(ws, ["python", "-m", "py_compile", *py_files])
            if proc.returncode != 0:
                return CheckStatus.FAILED, f"compile error: {_output(proc)}"
            notes.append(f"py_compile ok: {py_files}")
        if js_files:
            if not shutil.which("node"):
                return CheckStatus.NOT_CONFIGURED, "node is not installed"
            for path in js_files:
                proc = self._exec(ws, ["node", "--check", path])
                if proc.returncode != 0:
                    return CheckStatus.FAILED, f"compile error: {_output(proc)}"
            notes.append(f"node --check ok: {js_files}")
        if jsx_files:
            checker = jsx_checker(ws)
            if not checker:
                return CheckStatus.NEEDS_HUMAN_REVIEW, "JSX needs a project checker; none is installed"
            proc = self._exec(ws, [*checker, "--pretty", "false", "--noEmit", "--skipLibCheck",
                                   "--allowJs", "--jsx", "preserve", *jsx_files])
            if proc.returncode != 0:
                return CheckStatus.FAILED, f"compile error: {_output(proc)}"
            notes.append(f"JSX checker ok: {jsx_files}")
        if php_files:
            if not shutil.which("php"):
                return CheckStatus.NOT_CONFIGURED, "php is not installed"
            for path in php_files:
                proc = self._exec(ws, ["php", "-l", path])
                if proc.returncode != 0:
                    return CheckStatus.FAILED, f"compile error: {_output(proc)}"
            notes.append(f"php -l ok: {php_files}")
        for path in html_files:
            error = html_error((ws / path).read_text(encoding="utf-8"))
            if error:
                return CheckStatus.FAILED, f"HTML markup error in {path}: {error}"
        if html_files:
            notes.append(f"HTML parse ok: {html_files}")
        for path in css_files:
            error = css_error((ws / path).read_text(encoding="utf-8"))
            if error:
                return CheckStatus.FAILED, f"CSS error in {path}: {error}"
        if css_files:
            notes.append(f"CSS check ok: {css_files}")
        if not notes:
            return CheckStatus.FAILED, "no supported files changed"
        return CheckStatus.PASSED, "; ".join(notes)

    def _lint_counts(self, ws, js_files, php_files) -> dict[str, int | None]:
        counts: dict[str, int | None] = {}
        for language, files in (("javascript", [p for p in js_files if (ws / p).exists()]),
                                ("php", [p for p in php_files if (ws / p).exists()])):
            if not files:
                continue
            cmd = linter_command(language, ws, files)
            if not cmd:
                counts[language] = None
                continue
            counts[language] = lint_error_count(language, self._exec(ws, cmd).stdout)
        return counts

    def _lint(self, ws, py_files, js_files, php_files, base_ruff, base_lint, t0):
        if py_files:
            details: dict[tuple[str, str], list[str]] = {}
            after_ruff = self._ruff(ws, py_files, details)
            if base_ruff is None or after_ruff is None:
                return CheckResult(name=CheckName.RUFF, status=CheckStatus.ERROR,
                                   details="ruff failed to run or did not produce valid JSON output",
                                   duration_s=round(time.monotonic() - t0, 2))
            new = after_ruff - base_ruff
            if new:
                return self._result(
                    CheckName.RUFF, False, t0,
                    "new violations: " + ", ".join(f"{f} {code} x{n} ({'; '.join(details.get((f, code), [])[:3])})"
                                                   for (f, code), n in new.items()))
        missing = []
        for language, files in (("javascript", js_files), ("php", php_files)):
            if not files:
                continue
            cmd = linter_command(language, ws, files)
            if not cmd:
                missing.append(language)
                continue
            proc = self._exec(ws, cmd)
            after = lint_error_count(language, proc.stdout)
            before = base_lint.get(language)
            if after is None:
                return CheckResult(name=CheckName.RUFF, status=CheckStatus.ERROR,
                                   details=f"{language} lint did not produce valid JSON output",
                                   duration_s=round(time.monotonic() - t0, 2))
            if before is not None and after > before:
                return self._result(CheckName.RUFF, False, t0,
                                    f"{language} lint failed: {after} errors (base: {before})")
            if before is None and after:
                return self._result(CheckName.RUFF, False, t0, f"{language} lint failed: {after} errors")
        if missing:
            return CheckResult(name=CheckName.RUFF, status=CheckStatus.NOT_CONFIGURED,
                               details="no installed linter for " + ", ".join(missing),
                               duration_s=round(time.monotonic() - t0, 2))
        if py_files or js_files or php_files:
            return self._result(CheckName.RUFF, True, t0, "no new violations")
        return CheckResult(name=CheckName.RUFF, status=CheckStatus.SKIPPED, details="no Python files changed")

    def _tests(self, ws, py_files, js_files, jsx_files, php_files,
               base_tests, base_npm, js_cmd, php_cmd, base_php, t0, base_pytest=None):
        ran = False
        notes = []
        if py_files:
            ran = True
            no_python_tests = (base_tests is not None and base_tests.total == 0) or (
                base_tests is None and getattr(base_pytest, "returncode", None) == 5)
            if no_python_tests:
                notes.append("no Python tests in this repository")
            else:
                after_tests, after_proc = self._pytest_with_proc(ws, "after.xml")
                if base_tests is None or base_tests.passed == 0:
                    return CheckResult(name=CheckName.TESTS, status=CheckStatus.ERROR,
                                       details="no passing regression tests at the base commit; "
                                               "check that the repository's dependencies are installed",
                                       duration_s=round(time.monotonic() - t0, 2))
                if after_tests is None:
                    return self._result(CheckName.TESTS, False, t0, f"pytest produced no report: {_output(after_proc)}")
                broken = [f"{name} ({after_tests.outcomes.get(name, 'missing')})"
                          for name, outcome in base_tests.outcomes.items()
                          if outcome == "passed" and after_tests.outcomes.get(name) != "passed"]
                passed = (not broken and after_tests.failed <= base_tests.failed
                          and after_tests.passed >= base_tests.passed)
                summary = (f"{after_tests.passed} passed, {after_tests.failed} failed "
                           f"(base: {base_tests.passed} passed, {base_tests.failed} failed)")
                if broken:
                    summary += f"; no longer passing: {', '.join(broken[:10])}"
                if not passed:
                    return self._result(CheckName.TESTS, False, t0, f"{summary}\n{_output(after_proc)}")
                notes.append(summary)
        if js_files or jsx_files:
            ran = True
            if not js_cmd:
                notes.append("no JavaScript tests in this repository")
            else:
                after_npm = self._exec(ws, js_cmd)
                if base_npm is None or base_npm.returncode != 0:
                    return CheckResult(name=CheckName.TESTS, status=CheckStatus.ERROR,
                                       details="no passing JavaScript tests at the base commit",
                                       duration_s=round(time.monotonic() - t0, 2))
                if after_npm.returncode != 0:
                    return self._result(CheckName.TESTS, False, t0, f"JavaScript tests failed: {_output(after_npm)}")
                notes.append("JavaScript tests passed")
        if php_files:
            ran = True
            if not php_cmd:
                return CheckResult(name=CheckName.TESTS, status=CheckStatus.NOT_CONFIGURED,
                                   details="no PHP test command is configured",
                                   duration_s=round(time.monotonic() - t0, 2))
            after_php = self._exec(ws, php_cmd)
            if base_php is None or base_php.returncode != 0:
                return CheckResult(name=CheckName.TESTS, status=CheckStatus.ERROR,
                                   details="no passing PHP tests at the base commit",
                                   duration_s=round(time.monotonic() - t0, 2))
            if after_php.returncode != 0:
                return self._result(CheckName.TESTS, False, t0, f"PHP tests failed: {_output(after_php)}")
            notes.append("PHP tests passed")
        if not ran:
            return CheckResult(name=CheckName.TESTS, status=CheckStatus.NOT_CONFIGURED,
                               details="no test command for HTML or CSS changes",
                               duration_s=round(time.monotonic() - t0, 2))
        return self._result(CheckName.TESTS, True, t0, "; ".join(notes))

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
