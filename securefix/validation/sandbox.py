"""Sandbox checks: apply diff, compile, Ruff and regression tests.

`DockerExecutor` is the real sandbox (fresh container, no network except for the dependency
install step). `LocalExecutor` runs the same commands on the host and is for development only.
"""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Parse Ruff's JSON output.
import json
# Read the current user id on Linux/macOS for Docker file ownership.
import os
# Recognize secret environment variables.
import re
# Find executables (docker, git) on PATH.
import shutil
# Run external commands.
import subprocess
# Path to the current Python interpreter (local mode).
import sys
# Measure how long each check takes.
import time
# Parse pytest's JUnit XML report.
import xml.etree.ElementTree as ET
# Count Ruff violations per (file, rule).
from collections import Counter
# Simple container for test counts.
from dataclasses import dataclass
# Filesystem paths.
from pathlib import Path
# Describe the executor interface.
from typing import Protocol

# Contracts used for input and output.
from securefix.schemas import CheckName, CheckResult, CheckStatus, FixProposal
# Reuse the diff parser to find changed files.
from securefix.validation.policy import parse_unified_diff

# Folder inside the workspace for SecureFix files (diff, reports, dependencies).
STATE_DIR = ".securefix"
# Where target-repo dependencies are installed in Docker mode.
DEPS_DIR = f"{STATE_DIR}/deps"
# Git command that does not complain about folder ownership inside containers.
# core.autocrlf=false stops Git on Windows from rewriting line endings while applying a fix.
GIT = ["git", "-c", "safe.directory=*", "-c", "core.autocrlf=false"]
# Names of environment variables that hold credentials.
SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSWORD|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY", re.I)


# Environment for code from the target repository: the host environment without credentials.
def safe_env() -> dict[str, str]:
    # Keep everything except variables whose name marks them as secret.
    return {name: value for name, value in os.environ.items() if not SECRET_NAME.search(name)}


# Interface for "something that runs a command in the workspace".
class Executor(Protocol):
    # Short name: "docker" or "local".
    name: str

    # Return (True, "") if usable, otherwise (False, reason).
    def available(self) -> tuple[bool, str]: ...

    # Run one command in the workspace and return the finished process.
    def run(self, cmd: list[str], workdir: Path, network: bool, timeout_s: int) -> subprocess.CompletedProcess: ...


# Real sandbox: each command runs in a fresh Docker container.
class DockerExecutor:
    # Executor name.
    name = "docker"

    # Remember which image to use.
    def __init__(self, image: str):
        # Image built from docker/sandbox.Dockerfile.
        self.image = image

    # Check that Docker is installed, running and has the image.
    def available(self) -> tuple[bool, str]:
        # Docker CLI not on PATH.
        if not shutil.which("docker"):
            # Not usable.
            return False, "docker executable not found"
        # Ask Docker for the image; fails if the daemon is down or the image is missing.
        proc = subprocess.run(["docker", "image", "inspect", self.image], capture_output=True, text=True)
        # Inspect failed.
        if proc.returncode != 0:
            # Not usable, with Docker's error message.
            return False, f"docker daemon unreachable or image {self.image} missing: {proc.stderr.strip()[:200]}"
        # Ready to use.
        return True, ""

    # Run one command in a new container with the workspace mounted at /work.
    def run(self, cmd, workdir, network, timeout_s):
        # Base docker command: remove container after use, mount workspace, limit memory and CPU.
        docker = ["docker", "run", "--rm", "-v", f"{workdir.resolve()}:/work", "-w", "/work",
                  # Make installed dependencies importable; cap resources.
                  "-e", f"PYTHONPATH=/work/{DEPS_DIR}:/work", "--memory", "1g", "--cpus", "1"]
        # On Linux/macOS run as the host user so created files are not owned by root.
        if hasattr(os, "getuid"):
            # Same user and group ids as the host.
            docker += ["--user", f"{os.getuid()}:{os.getgid()}"]
        # No network unless this step explicitly needs it (only dependency install).
        if not network:
            # Disable networking.
            docker += ["--network", "none"]
        # Run the container and capture its output.
        return subprocess.run(docker + [self.image, *cmd], capture_output=True, text=True, encoding="utf-8",
                              # Unreadable bytes must not crash the check.
                              errors="replace", timeout=timeout_s)


# Development fallback: runs the same commands directly on this machine.
class LocalExecutor:
    """Development fallback without isolation. Never use against untrusted repositories."""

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
                              env=safe_env(), timeout=timeout_s)


# Test totals from one pytest run.
@dataclass
class TestCounts:
    total: int  # tests collected
    passed: int  # tests passed
    failed: int  # failures + errors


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
    # Passed = total minus failed minus skipped.
    return TestCounts(total=total, passed=total - failed - skipped, failed=failed)


# Runs checks 2-5 (sandbox_apply, compile, ruff, tests) for one fix.
class Sandbox:
    # Choose the executor (Docker or local) and a per-command timeout.
    def __init__(self, executor: Executor, timeout_s: int = 600):
        # Docker or local executor.
        self.executor = executor
        # Max seconds per command.
        self.timeout_s = timeout_s

    # Apply the fix in `workspace` and run the checks; stops at the first check that does not pass.
    def run_checks(self, workspace: Path, proposal: FixProposal) -> list[CheckResult]:
        """Run sandbox_apply, compile, ruff, tests in order; stop at the first FAILED/ERROR."""
        # Make sure the executor can run.
        ok, why = self.executor.available()
        # Docker missing/down: infrastructure error, not the fix's fault.
        if not ok:
            # ERROR routes the alert to human review without using an attempt.
            return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                details=f"sandbox unavailable ({self.executor.name}): {why}")]

        # SecureFix folder inside the workspace.
        state = workspace / STATE_DIR
        # Create it if needed.
        state.mkdir(exist_ok=True)
        # Save the diff with Unix line endings so `git apply` can read it.
        (state / "fix.diff").write_text(proposal.unified_diff, encoding="utf-8", newline="\n")
        # Files touched by the diff.
        changed = [c.path for c in parse_unified_diff(proposal.unified_diff)]
        # Python files among them (compile and Ruff only apply to these).
        py_files = [p for p in changed if p.endswith(".py")]

        # A command that runs too long becomes an infrastructure error.
        try:
            # Run all checks.
            return self._run(workspace, changed, py_files)
        # Some command exceeded the timeout.
        except subprocess.TimeoutExpired as exc:
            # ERROR routes the alert to human review.
            return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                details=f"sandbox timeout after {self.timeout_s}s: {exc.cmd}")]

    # Run one command through the executor.
    def _exec(self, workspace: Path, cmd: list[str], network: bool = False) -> subprocess.CompletedProcess:
        # Network is off unless explicitly requested.
        return self.executor.run(cmd, workspace, network, self.timeout_s)

    # The actual check sequence.
    def _run(self, ws: Path, changed: list[str], py_files: list[str]) -> list[CheckResult]:
        # Results collected so far.
        results: list[CheckResult] = []

        # Setup (not a check): dependencies and an isolated git index for `git apply`.
        t0 = time.monotonic()
        # In Docker the container is empty, so install the target repo's dependencies first.
        if self.executor.name == "docker" and (ws / "requirements.txt").exists():
            # pip install into .securefix/deps (the only step with network access).
            proc = self._exec(ws, ["python", "-m", "pip", "install", "-q", "-r", "requirements.txt",
                                   "--target", DEPS_DIR], network=True)
            # Install failed.
            if proc.returncode != 0:
                # Infrastructure error.
                return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                    details=f"dependency install failed: {_output(proc)}")]
        # Make the workspace its own git repo so `git apply` uses paths relative to it.
        if not (ws / ".git").exists():
            # Create an empty repo.
            self._exec(ws, [*GIT, "init", "-q"])

        # Ruff violations BEFORE the fix (only files that exist at base).
        base_ruff = self._ruff(ws, [p for p in py_files if (ws / p).exists()])
        # Test results BEFORE the fix.
        base_tests = self._pytest(ws, "base.xml")

        # 1. Apply (-C1: at least 1 context line must match on each side; LLMs often get outer context wrong).
        # Apply the diff, keeping the line endings of Windows (CRLF) files.
        check = self._apply(ws, changed)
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
            after_ruff = self._ruff(ws, py_files)
            # Ruff did not return parseable output.
            if base_ruff is None or after_ruff is None:
                # Infrastructure error.
                results.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.ERROR,
                                           details="ruff did not produce JSON output",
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
                # Failure message listing file, rule and count.
                else "new violations: " + ", ".join(f"{f} {code} x{n}" for (f, code), n in new.items())))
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
        # No more failures than before and at least as many passes as before.
        passed = after_tests.failed <= base_tests.failed and after_tests.passed >= base_tests.passed
        # Before/after summary.
        summary = (f"{after_tests.passed} passed, {after_tests.failed} failed "
                   f"(base: {base_tests.passed} passed, {base_tests.failed} failed)")
        # Record the tests result (include pytest output on failure for the Fix Agent).
        results.append(self._result(CheckName.TESTS, passed, t0,
                                    summary if passed else f"{summary}\n{_output(after_proc)}"))
        # All sandbox checks done.
        return results

    # Apply fix.diff. The diff uses LF, so pure CRLF files are converted to LF first and restored afterwards.
    def _apply(self, ws: Path, changed: list[str]) -> subprocess.CompletedProcess:
        # Files that use CRLF on every line.
        crlf: list[Path] = []
        # Look at each file the diff touches.
        for path in (ws / name for name in changed):
            # Current bytes (empty for a missing file).
            data = path.read_bytes() if path.is_file() else b""
            # Only convert when every newline is CRLF, so mixed files are never altered.
            if data.count(b"\r\n") and data.count(b"\r\n") == data.count(b"\n"):
                # Temporarily use LF.
                path.write_bytes(data.replace(b"\r\n", b"\n"))
                # Remember to restore it.
                crlf.append(path)
        # Restore the endings even if Git fails.
        try:
            # git apply command.
            apply = [*GIT, "apply", "-C1", "--whitespace=nowarn"]
            # Dry run first.
            proc = self._exec(ws, [*apply, "--check", f"{STATE_DIR}/fix.diff"])
            # Apply only when the dry run succeeds.
            if proc.returncode == 0:
                # Change the files.
                proc = self._exec(ws, [*apply, f"{STATE_DIR}/fix.diff"])
            # Result of the last command.
            return proc
        # Always runs.
        finally:
            # Put CRLF back on converted files.
            for path in crlf:
                # Convert every LF line ending.
                path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))

    # Run Ruff on `files` and count violations per (file, rule); None if Ruff output is unreadable.
    def _ruff(self, ws: Path, files: list[str]) -> Counter | None:
        # Nothing to lint.
        if not files:
            # Empty count.
            return Counter()
        # JSON output; --exit-zero so violations do not count as a crash.
        proc = self._exec(ws, ["python", "-m", "ruff", "check", "--no-cache", "--exit-zero",
                               "--output-format", "json", *files])
        # Parse Ruff's output.
        try:
            # List of violation objects.
            items = json.loads(proc.stdout or "[]")
        # Not JSON (Ruff missing or crashed).
        except json.JSONDecodeError:
            # Signal "unreadable".
            return None
        # (file, rule) -> count.
        counts: Counter = Counter()
        # Count each violation.
        for item in items:
            # Absolute path from Ruff, normalised to forward slashes.
            name = item.get("filename", "").replace("\\", "/")
            # Map it back to the repo-relative path we passed in.
            rel = next((f for f in files if name.endswith(f)), name)
            # Rule code, or "syntax" for parse errors (which have no code).
            counts[(rel, item.get("code") or "syntax")] += 1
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
