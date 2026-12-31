"""Syntax, lint, and test helpers for the approved-repository language adapters."""

from __future__ import annotations

import json
import os
import shutil
from html.parser import HTMLParser
from pathlib import Path

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
        "track", "wbr"}
OPTIONAL_END = {"html", "head", "body", "p", "li", "dt", "dd", "tr", "td", "th", "option", "thead",
                "tbody", "tfoot", "colgroup", "rt", "rp"}
HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
ESLINTRC = ("eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts",
            ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml")
JESTRC = ("jest.config.js", "jest.config.ts", "jest.config.mjs", "jest.config.cjs", "jest.config.json")


class _Markup(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.error = ""

    def handle_starttag(self, tag, attrs):
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        return

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        while self.stack and self.stack[-1] in OPTIONAL_END and self.stack[-1] != tag:
            self.stack.pop()
        if not self.stack or self.stack[-1] != tag:
            self.error = f"unmatched </{tag}>"
            return
        self.stack.pop()


def html_error(text: str) -> str:
    parser = _Markup()
    try:
        parser.feed(text)
        parser.close()
    except Exception as exc:
        return f"HTML parse error: {exc}"
    if parser.error:
        return parser.error
    leftover = [tag for tag in parser.stack if tag not in OPTIONAL_END]
    return f"unclosed <{leftover[0]}>" if leftover else ""


def css_error(text: str) -> str:
    i, depth, n = 0, 0, len(text)
    while i < n:
        char = text[i]
        if char in "\"'":
            quote = char
            i += 1
            while i < n and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            if i >= n:
                return "unclosed string"
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return "unclosed comment"
            i = end + 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return "unbalanced braces"
        i += 1
    return "unbalanced braces" if depth else ""


def tool_roots(workspace: Path) -> list[Path]:
    roots = [workspace.resolve()]
    for candidate in (PROJECT, Path.cwd().resolve()):
        if candidate not in roots:
            roots.append(candidate)
    return roots


def find_tool(workspace: Path, *relatives: str) -> Path | None:
    for root in tool_roots(workspace):
        for relative in relatives:
            path = root / relative
            if path.is_file():
                return path
    return None


def jsx_checker(workspace: Path) -> list[str] | None:
    local = find_tool(workspace, "node_modules/typescript/bin/tsc",
                      f"node_modules/.bin/{'tsc.cmd' if os.name == 'nt' else 'tsc'}")
    found = str(local) if local else shutil.which("tsc")
    if not found:
        return None
    # Windows cannot start the extensionless TypeScript script unless Node launches it.
    if Path(found).suffix.lower() == ".js" or (os.name == "nt" and Path(found).suffix.lower() not in {".cmd", ".bat", ".exe", ".com"}):
        return ["node", found]
    return [found]


def npm_test_script(workspace: Path) -> bool:
    path = workspace / "package.json"
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    scripts = data.get("scripts") if isinstance(data, dict) else None
    return isinstance(scripts, dict) and bool(str(scripts.get("test") or "").strip())


def _has_named(workspace: Path, names: tuple[str, ...]) -> bool:
    return any((workspace / name).is_file() for name in names)


def has_js_tests(workspace: Path) -> bool:
    if _has_named(workspace, JESTRC):
        return True
    return any(next(workspace.rglob(pattern), None) for pattern in
               ("*.test.js", "*.spec.js", "*.test.jsx", "*.spec.jsx"))


def js_test_command(workspace: Path) -> list[str] | None:
    if npm_test_script(workspace) and shutil.which("npm"):
        return ["npm", "test"]
    jest = find_tool(workspace, "node_modules/jest/bin/jest.js")
    if not jest or not has_js_tests(workspace):
        found = shutil.which("jest")
        if found and has_js_tests(workspace):
            return [found, "--rootDir", str(workspace)]
        return None
    cmd = ["node", str(jest), "--rootDir", str(workspace)]
    if not _has_named(workspace, JESTRC):
        cmd.extend(["--config", str(HERE / "jest.default.config.cjs")])
    return cmd


def php_test_command(workspace: Path) -> list[str] | None:
    phpunit = find_tool(workspace, "vendor/phpunit/phpunit/phpunit", "vendor/bin/phpunit")
    has_suite = _has_named(workspace, ("phpunit.xml", "phpunit.xml.dist")) or next(workspace.rglob("*Test.php"), None)
    if phpunit and has_suite:
        return ["php", str(phpunit), "--colors=never"]
    if shutil.which("phpunit") and has_suite:
        return ["phpunit", "--colors=never"]
    composer = workspace / "composer.json"
    if composer.is_file() and shutil.which("composer"):
        try:
            data = json.loads(composer.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if isinstance(scripts, dict) and scripts.get("test"):
            return ["composer", "test"]
    return None


def linter_command(language: str, workspace: Path, files: list[str]) -> list[str] | None:
    if language == "javascript":
        eslint = find_tool(workspace, "node_modules/eslint/bin/eslint.js")
        if eslint:
            cmd = ["node", str(eslint), "-f", "json"]
            if not _has_named(workspace, ESLINTRC):
                cmd.extend(["--config", str(HERE / "eslint.default.config.cjs")])
            return [*cmd, *files]
        found = shutil.which("eslint")
        return [found, "-f", "json", *files] if found else None
    if language == "php":
        phpcs = find_tool(workspace, "vendor/squizlabs/php_codesniffer/bin/phpcs", "vendor/bin/phpcs")
        if phpcs:
            return ["php", str(phpcs), "--report=json", "-q", *files]
        found = shutil.which("phpcs")
        return [found, "--report=json", "-q", *files] if found else None
    return None


def lint_error_count(language: str, stdout: str) -> int | None:
    text = (stdout or "").strip()
    if not text:
        return None
    start = text.find("{" if language == "php" else "[")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        if language == "php":
            end = text.rfind("}")
            try:
                data = json.loads(text[start:end + 1])
            except ValueError:
                return None
        else:
            return None
    if language == "javascript" and isinstance(data, list):
        return sum(int(item.get("errorCount") or 0) for item in data if isinstance(item, dict))
    if language == "php" and isinstance(data, dict):
        totals = data.get("totals") if isinstance(data.get("totals"), dict) else {}
        return int(totals.get("errors") or 0)
    return None
