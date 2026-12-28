"""Sandbox checks: apply diff, compile, Ruff and regression tests.

`DockerExecutor` is the real sandbox (fresh container, no network except for the dependency
install step). `LocalExecutor` runs the same commands on the host and is for development only.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from securefix.schemas import CheckName, CheckResult, CheckStatus, FixProposal
from securefix.validation.policy import parse_unified_diff

STATE_DIR = ".securefix"
DEPS_DIR = f"{STATE_DIR}/deps"
GIT = ["git", "-c", "safe.directory=*"]


class Executor(Protocol):
    name: str

    def available(self) -> tuple[bool, str]: ...

    def run(self, cmd: list[str], workdir: Path, network: bool, timeout_s: int) -> subprocess.CompletedProcess: ...


class DockerExecutor:
    name = "docker"

    def __init__(self, image: str):
        self.image = image

    def available(self) -> tuple[bool, str]:
        if not shutil.which("docker"):
            return False, "docker executable not found"
        proc = subprocess.run(["docker", "image", "inspect", self.image], capture_output=True, text=True)
        if proc.returncode != 0:
            return False, f"docker daemon unreachable or image {self.image} missing: {proc.stderr.strip()[:200]}"
        return True, ""

    def run(self, cmd, workdir, network, timeout_s):
        docker = ["docker", "run", "--rm", "-v", f"{workdir.resolve()}:/work", "-w", "/work",
                  "-e", f"PYTHONPATH=/work/{DEPS_DIR}:/work", "--memory", "1g", "--cpus", "1"]
        if hasattr(os, "getuid"):
            docker += ["--user", f"{os.getuid()}:{os.getgid()}"]
        if not network:
            docker += ["--network", "none"]
        return subprocess.run(docker + [self.image, *cmd], capture_output=True, text=True, timeout=timeout_s)


class LocalExecutor:
    """Development fallback without isolation. Never use against untrusted repositories."""

    name = "local"

    def available(self) -> tuple[bool, str]:
        return (True, "") if shutil.which("git") else (False, "git executable not found")

    def run(self, cmd, workdir, network, timeout_s):
        if cmd and cmd[0] == "python":
            cmd = [sys.executable, *cmd[1:]]
        return subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, timeout=timeout_s)


@dataclass
class TestCounts:
    total: int
    passed: int
    failed: int


def _output(proc: subprocess.CompletedProcess, limit: int = 1500) -> str:
    text = (proc.stdout or "") + (proc.stderr or "")
    return text.strip()[-limit:]


def _parse_junit(path: Path) -> TestCounts | None:
    if not path.exists():
        return None
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = sum(int(s.get("tests", 0)) for s in suites)
    failed = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    return TestCounts(total=total, passed=total - failed - skipped, failed=failed)


class Sandbox:
    def __init__(self, executor: Executor, timeout_s: int = 600):
        self.executor = executor
        self.timeout_s = timeout_s

    def run_checks(self, workspace: Path, proposal: FixProposal) -> list[CheckResult]:
        """Run sandbox_apply, compile, ruff, tests in order; stop at the first FAILED/ERROR."""
        ok, why = self.executor.available()
        if not ok:
            return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                details=f"sandbox unavailable ({self.executor.name}): {why}")]

        state = workspace / STATE_DIR
        state.mkdir(exist_ok=True)
        (state / "fix.diff").write_text(proposal.unified_diff, encoding="utf-8", newline="\n")
        changed = [c.path for c in parse_unified_diff(proposal.unified_diff)]
        py_files = [p for p in changed if p.endswith(".py")]

        try:
            return self._run(workspace, changed, py_files)
        except subprocess.TimeoutExpired as exc:
            return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                details=f"sandbox timeout after {self.timeout_s}s: {exc.cmd}")]

    def _exec(self, workspace: Path, cmd: list[str], network: bool = False) -> subprocess.CompletedProcess:
        return self.executor.run(cmd, workspace, network, self.timeout_s)

    def _run(self, ws: Path, changed: list[str], py_files: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []

        # Setup (not a check): dependencies and an isolated git index for `git apply`.
        t0 = time.monotonic()
        if self.executor.name == "docker" and (ws / "requirements.txt").exists():
            proc = self._exec(ws, ["python", "-m", "pip", "install", "-q", "-r", "requirements.txt",
                                   "--target", DEPS_DIR], network=True)
            if proc.returncode != 0:
                return [CheckResult(name=CheckName.SANDBOX_APPLY, status=CheckStatus.ERROR,
                                    details=f"dependency install failed: {_output(proc)}")]
        if not (ws / ".git").exists():
            self._exec(ws, [*GIT, "init", "-q"])

        base_ruff = self._ruff(ws, [p for p in py_files if (ws / p).exists()])
        base_tests = self._pytest(ws, "base.xml")

        # 1. Apply
        check = self._exec(ws, [*GIT, "apply", "--check", "--whitespace=nowarn", f"{STATE_DIR}/fix.diff"])
        if check.returncode == 0:
            check = self._exec(ws, [*GIT, "apply", "--whitespace=nowarn", f"{STATE_DIR}/fix.diff"])
        results.append(self._result(CheckName.SANDBOX_APPLY, check.returncode == 0, t0,
                                    "diff applied cleanly" if check.returncode == 0
                                    else f"git apply failed: {_output(check)}"))
        if check.returncode != 0:
            return results

        # 2. Compile
        t0 = time.monotonic()
        if py_files:
            proc = self._exec(ws, ["python", "-m", "py_compile", *py_files])
            results.append(self._result(CheckName.COMPILE, proc.returncode == 0, t0,
                                        f"py_compile ok: {py_files}" if proc.returncode == 0
                                        else f"compile error: {_output(proc)}"))
            if proc.returncode != 0:
                return results
        else:
            results.append(CheckResult(name=CheckName.COMPILE, status=CheckStatus.SKIPPED,
                                       details="no Python files changed"))

        # 3. Ruff: only new violations in changed files fail.
        t0 = time.monotonic()
        if py_files:
            after_ruff = self._ruff(ws, py_files)
            if base_ruff is None or after_ruff is None:
                results.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.ERROR,
                                           details="ruff did not produce JSON output",
                                           duration_s=round(time.monotonic() - t0, 2)))
                return results
            new = after_ruff - base_ruff
            results.append(self._result(
                CheckName.RUFF, not new, t0,
                "no new violations" if not new
                else "new violations: " + ", ".join(f"{f} {code} x{n}" for (f, code), n in new.items())))
            if new:
                return results
        else:
            results.append(CheckResult(name=CheckName.RUFF, status=CheckStatus.SKIPPED,
                                       details="no Python files changed"))

        # 4. Regression tests
        t0 = time.monotonic()
        after_tests, after_proc = self._pytest_with_proc(ws, "after.xml")
        if base_tests is None or base_tests.total == 0:
            results.append(CheckResult(name=CheckName.TESTS, status=CheckStatus.ERROR,
                                       details="no regression tests found at base commit",
                                       duration_s=round(time.monotonic() - t0, 2)))
            return results
        if after_tests is None:
            results.append(self._result(CheckName.TESTS, False, t0,
                                        f"pytest produced no report: {_output(after_proc)}"))
            return results
        passed = after_tests.failed <= base_tests.failed and after_tests.passed >= base_tests.passed
        summary = (f"{after_tests.passed} passed, {after_tests.failed} failed "
                   f"(base: {base_tests.passed} passed, {base_tests.failed} failed)")
        results.append(self._result(CheckName.TESTS, passed, t0,
                                    summary if passed else f"{summary}\n{_output(after_proc)}"))
        return results

    def _ruff(self, ws: Path, files: list[str]) -> Counter | None:
        if not files:
            return Counter()
        proc = self._exec(ws, ["python", "-m", "ruff", "check", "--no-cache", "--exit-zero",
                               "--output-format", "json", *files])
        try:
            items = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            return None
        counts: Counter = Counter()
        for item in items:
            name = item.get("filename", "").replace("\\", "/")
            rel = next((f for f in files if name.endswith(f)), name)
            counts[(rel, item.get("code") or "syntax")] += 1
        return counts

    def _pytest(self, ws: Path, report: str) -> TestCounts | None:
        return self._pytest_with_proc(ws, report)[0]

    def _pytest_with_proc(self, ws: Path, report: str):
        path = ws / STATE_DIR / report
        path.unlink(missing_ok=True)
        proc = self._exec(ws, ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               f"--junitxml={STATE_DIR}/{report}"])
        return _parse_junit(path), proc

    @staticmethod
    def _result(name: CheckName, ok: bool, t0: float, details: str) -> CheckResult:
        return CheckResult(name=name, status=CheckStatus.PASSED if ok else CheckStatus.FAILED,
                           details=details, duration_s=round(time.monotonic() - t0, 2))
