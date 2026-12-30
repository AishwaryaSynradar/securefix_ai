"""Stable finding identity for scan comparison."""

from __future__ import annotations


def finding_identity(repo: str, rule_id: str, path: str, line: int) -> str:
    return f"{repo}|{rule_id}|{path}|{line}"


def compare_findings(previous: list[dict], current: list[dict]) -> dict:
    def key(item: dict) -> str:
        return finding_identity(item.get("repo", ""), item.get("rule_id", ""),
                                item.get("path", ""), int(item.get("line") or 0))

    before = {key(item): item for item in previous}
    after = {key(item): item for item in current}
    return {
        "newly_detected": [after[k] for k in after.keys() - before.keys()],
        "resolved": [before[k] for k in before.keys() - after.keys()],
        "persistent": [after[k] for k in after.keys() & before.keys()],
    }
