"""Build an AlertContext from a CodeQL alert, its SARIF data flow and the source files."""

from __future__ import annotations

import logging
import re

from securefix.github.client import GitHubClient, GitHubError
from securefix.schemas import Alert, AlertContext, CodeSnippet, DataFlowStep, Location

log = logging.getLogger(__name__)

_CWE_TAG = re.compile(r"external/cwe/cwe-0*(\d+)$")


def cwe_from_tags(tags: list[str]) -> list[str]:
    return [f"CWE-{m.group(1)}" for t in tags if (m := _CWE_TAG.search(t))]


def alert_from_api(data: dict) -> Alert:
    rule = data.get("rule") or {}
    instance = data["most_recent_instance"]
    loc = instance["location"]
    return Alert(
        number=data["number"],
        rule_id=rule.get("id", ""),
        rule_description=rule.get("description") or "",
        security_severity_level=rule.get("security_severity_level"),
        cwe=cwe_from_tags(rule.get("tags") or []),
        message=(instance.get("message") or {}).get("text", ""),
        html_url=data.get("html_url", ""),
        location=Location(
            path=loc["path"],
            start_line=loc["start_line"],
            end_line=loc.get("end_line") or loc["start_line"],
            start_column=loc.get("start_column"),
            end_column=loc.get("end_column"),
        ),
    )


def extract_data_flow(sarif: dict, rule_id: str, path: str, start_line: int) -> list[dict]:
    """Return flow steps [{path, start_line, end_line, message}] for the matching SARIF result."""
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            if result.get("ruleId") != rule_id:
                continue
            phys = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            if phys.get("artifactLocation", {}).get("uri") != path:
                continue
            if phys.get("region", {}).get("startLine") != start_line:
                continue
            flows = result.get("codeFlows") or []
            if not flows:
                return []
            steps = []
            for item in flows[0]["threadFlows"][0]["locations"]:
                location = item["location"]
                p = location["physicalLocation"]
                region = p.get("region", {})
                steps.append(
                    {
                        "path": p["artifactLocation"]["uri"],
                        "start_line": region["startLine"],
                        "end_line": region.get("endLine", region["startLine"]),
                        "message": (location.get("message") or {}).get("text", ""),
                    }
                )
            return steps
    return []


def _windows(lines_of_interest: set[int], total: int, window: int, max_lines: int) -> tuple[list[range], bool]:
    if total <= max_lines:
        return [range(1, total + 1)], False
    ranges: list[list[int]] = []
    for line in sorted(lines_of_interest):
        start, end = max(1, line - window), min(total, line + window)
        if ranges and start <= ranges[-1][1] + 1:
            ranges[-1][1] = max(ranges[-1][1], end)
        else:
            ranges.append([start, end])
    out, used, truncated = [], 0, False
    for start, end in ranges:
        if used >= max_lines:
            truncated = True
            break
        limit = start + (max_lines - used) - 1
        if end > limit:
            end, truncated = limit, True
        out.append(range(start, end + 1))
        used += end - start + 1
    return out, truncated


class ContextBuilder:
    def __init__(self, client: GitHubClient, window: int = 15, max_lines_per_file: int = 200):
        self.client = client
        self.window = window
        self.max_lines_per_file = max_lines_per_file

    def build(self, repo: str, alert_data: dict, run_id: str) -> AlertContext:
        alert = alert_from_api(alert_data)
        instance = alert_data["most_recent_instance"]
        commit_sha, ref = instance["commit_sha"], instance["ref"]

        raw_flow = self._data_flow(repo, alert, ref, commit_sha)

        interest: dict[str, set[int]] = {alert.location.path: set(range(alert.location.start_line,
                                                                         alert.location.end_line + 1))}
        for step in raw_flow:
            interest.setdefault(step["path"], set()).update(range(step["start_line"], step["end_line"] + 1))

        files: dict[str, list[str]] = {}
        snippets: list[CodeSnippet] = []
        truncated = False
        for path, lines in interest.items():
            content = self.client.get_file(repo, path, commit_sha).splitlines()
            files[path] = content
            ranges, cut = _windows(lines, len(content), self.window, self.max_lines_per_file)
            truncated |= cut
            for r in ranges:
                snippets.append(
                    CodeSnippet(path=path, start_line=r.start, end_line=r.stop - 1,
                                content="\n".join(content[r.start - 1:r.stop - 1]) + "\n")
                )

        data_flow = []
        for i, step in enumerate(raw_flow, start=1):
            kind = "source" if i == 1 else "sink" if i == len(raw_flow) else "step"
            src = files.get(step["path"], [])
            snippet = "\n".join(src[step["start_line"] - 1:step["end_line"]]).strip()
            data_flow.append(DataFlowStep(step=i, kind=kind, snippet=snippet, **step))

        return AlertContext(
            run_id=run_id, repo=repo, base_ref=ref, commit_sha=commit_sha, alert=alert,
            data_flow=data_flow, code_context=snippets, context_truncated=truncated,
        )

    def _data_flow(self, repo: str, alert: Alert, ref: str, commit_sha: str) -> list[dict]:
        try:
            analyses = [a for a in self.client.list_analyses(repo, ref=ref) if a.get("commit_sha") == commit_sha]
            if not analyses:
                return []
            latest = max(analyses, key=lambda a: a.get("created_at", ""))
            sarif = self.client.get_analysis_sarif(repo, latest["id"])
        except GitHubError as exc:
            log.warning("SARIF data flow unavailable for alert %s: %s", alert.number, exc)
            return []
        return extract_data_flow(sarif, alert.rule_id, alert.location.path, alert.location.start_line)
