"""Deterministic language detection and adapter capability checks."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".php": "php", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
    ".cs": "csharp", ".go": "go", ".rb": "ruby", ".html": "html", ".htm": "html", ".css": "css",
}
MANIFESTS = {
    "requirements.txt": "python", "pyproject.toml": "python", "package.json": "javascript",
    "tsconfig.json": "typescript", "pom.xml": "java", "build.gradle": "java", "composer.json": "php",
    "go.mod": "go", "Gemfile": "ruby",
}
EXCLUDED = {"node_modules", "vendor", "dist", "build", ".venv", "__pycache__", ".git"}
TOOLS = {
    "python": ["python", "ruff", "pytest"],
    "javascript": ["node", "npm", "eslint"],
    "jquery": ["node"],
    "react": ["node"],
    "typescript": ["node", "npm"],
    "java": ["javac"],
    "php": ["php", "phpcs"],
    "html": [],
    "css": [],
    "c": ["gcc"],
    "cpp": ["g++"],
    "csharp": ["dotnet"],
    "go": ["go"],
    "ruby": ["ruby"],
}
READY = {
    "python": ("python", "ruff", "pytest"),
    "javascript": ("node",),
    "jquery": ("node",),
    "react": ("node",),
    "php": ("php",),
    "html": (),
    "css": (),
}
SUPPORTED_SUFFIXES = {".py", ".js", ".jsx", ".php", ".html", ".htm", ".css"}


def _bump(counts: dict[str, int], name: str) -> None:
    counts[name] = counts.get(name, 0) + 1


def _package_frameworks(text: str) -> set[str]:
    try:
        data = json.loads(text)
    except ValueError:
        return set()
    if not isinstance(data, dict):
        return set()
    deps: dict = {}
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        block = data.get(key) or {}
        if isinstance(block, dict):
            deps.update(block)
    found = set()
    if "jquery" in deps:
        found.add("jquery")
    if "react" in deps or "react-dom" in deps:
        found.add("react")
    return found


def detect_languages(paths: list[str], texts: dict[str, str] | None = None) -> dict:
    counts: dict[str, int] = {}
    manifests = []
    excluded = []
    for path in paths:
        parts = path.replace("\\", "/").split("/")
        if any(part in EXCLUDED for part in parts):
            excluded.append(path)
            continue
        name = parts[-1]
        if name in MANIFESTS:
            manifests.append(path)
            counts[MANIFESTS[name]] = counts.get(MANIFESTS[name], 0) + 1
        language = EXTENSIONS.get(Path(name).suffix.lower())
        if language:
            counts[language] = counts.get(language, 0) + 1
        lowered = name.lower()
        if "jquery" in lowered:
            _bump(counts, "jquery")
        if "react" in lowered:
            _bump(counts, "react")
    for path, text in (texts or {}).items():
        name = Path(path.replace("\\", "/")).name
        if name == "package.json":
            for framework in _package_frameworks(text):
                _bump(counts, framework)
        lowered = text.lower()
        if "jquery" in lowered:
            _bump(counts, "jquery")
        if "from 'react'" in lowered or 'from "react"' in lowered or "require('react')" in lowered \
                or 'require("react")' in lowered or "react-dom" in lowered:
            _bump(counts, "react")
    return {"languages": counts, "manifests": manifests, "excluded_generated_paths": excluded[:50]}


def _tool_present(tool: str) -> bool:
    if shutil.which(tool):
        return True
    # The sandbox runs Ruff and pytest as `python -m ...`, so PATH is not required.
    if tool in {"ruff", "pytest"} and importlib.util.find_spec(tool) is not None:
        return True
    root = Path(__file__).resolve().parents[1]
    local = {
        "eslint": root / "node_modules" / "eslint" / "bin" / "eslint.js",
        "phpcs": root / "vendor" / "squizlabs" / "php_codesniffer" / "bin" / "phpcs",
        "phpunit": root / "vendor" / "phpunit" / "phpunit" / "phpunit",
        "jest": root / "node_modules" / "jest" / "bin" / "jest.js",
    }
    return tool in local and local[tool].is_file()


def adapter_status(language: str) -> dict:
    tools = TOOLS.get(language, [])
    found = {tool: _tool_present(tool) for tool in tools}
    needed = READY.get(language)
    ready = needed is not None and all(found.get(tool) or _tool_present(tool) for tool in needed)
    if language in {"html", "css"}:
        ready = True
        reason = f"{language.upper()} uses a built-in syntax check on the approved repository only."
    elif ready and language == "python":
        reason = "Python uses the existing compile, Ruff, pytest, and ast checks on the approved repository only."
    elif ready:
        reason = f"{language} is validated on the approved repository when its required tools are present."
    elif language in READY:
        reason = f"{language} tools are missing. A missing mandatory check is not a pass."
    else:
        reason = "This language is detected only. It is outside the approved validation set."
    return {"language": language, "tools": found, "supported": bool(ready), "reason": reason}


def registry() -> list[dict]:
    return [adapter_status(name) for name in TOOLS]
