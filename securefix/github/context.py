"""Build an AlertContext from a CodeQL alert, its SARIF data flow and the source files."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Parse Python files to find imports and enclosing functions.
import ast
# Log a warning when the SARIF data flow cannot be fetched.
import logging
# Regular expression to read CWE numbers from rule tags.
import re

# GitHub client and its error type.
from securefix.github.client import GitHubClient, GitHubError
# Contracts this module builds.
from securefix.schemas import Alert, AlertContext, CodeSnippet, DataFlowStep, Location

# Logger for this module.
log = logging.getLogger(__name__)

# Matches CodeQL tags like "external/cwe/cwe-089" and captures the number without leading zeros.
_CWE_TAG = re.compile(r"external/cwe/cwe-0*(\d+)$")


# Convert CodeQL rule tags into CWE ids, e.g. ["external/cwe/cwe-089"] -> ["CWE-89"].
def cwe_from_tags(tags: list[str]) -> list[str]:
    # Keep only tags that match the CWE pattern and format them.
    return [f"CWE-{m.group(1)}" for t in tags if (m := _CWE_TAG.search(t))]


# Convert a GitHub code scanning alert (API JSON) into our Alert contract.
def alert_from_api(data: dict) -> Alert:
    # Rule details (id, description, severity, tags).
    rule = data.get("rule") or {}
    # Latest occurrence of the alert (commit, ref, location, message).
    instance = data["most_recent_instance"]
    # File location of that occurrence.
    loc = instance["location"]
    # Build the contract.
    return Alert(
        # Alert number on GitHub.
        number=data["number"],
        # CodeQL query id.
        rule_id=rule.get("id", ""),
        # Rule description (may be missing).
        rule_description=rule.get("description") or "",
        # Security severity (None for non-security rules).
        security_severity_level=rule.get("security_severity_level"),
        # CWE ids from the rule tags.
        cwe=cwe_from_tags(rule.get("tags") or []),
        # Alert message text.
        message=(instance.get("message") or {}).get("text", ""),
        # Link to the alert.
        html_url=data.get("html_url", ""),
        # Primary location.
        location=Location(
            # File path.
            path=loc["path"],
            # First line.
            start_line=loc["start_line"],
            # Last line (defaults to the first line if missing).
            end_line=loc.get("end_line") or loc["start_line"],
            # Optional first column.
            start_column=loc.get("start_column"),
            # Optional last column.
            end_column=loc.get("end_column"),
        ),
    )


# Find the SARIF result for this alert and return its data-flow steps.
def extract_data_flow(sarif: dict, rule_id: str, path: str, start_line: int) -> list[dict]:
    """Return flow steps [{path, start_line, end_line, message}] for the matching SARIF result."""
    # A SARIF file can contain several runs.
    for run in sarif.get("runs", []):
        # Each run contains many results (one per finding).
        for result in run.get("results", []):
            # Must be the same CodeQL rule.
            if result.get("ruleId") != rule_id:
                # Not our alert.
                continue
            # Primary physical location of this result.
            phys = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            # Must be the same file.
            if phys.get("artifactLocation", {}).get("uri") != path:
                # Not our alert.
                continue
            # Must start on the same line.
            if phys.get("region", {}).get("startLine") != start_line:
                # Not our alert.
                continue
            # Data-flow paths for this result (CodeQL "path" queries only).
            flows = result.get("codeFlows") or []
            # Some queries have no flow path.
            if not flows:
                # Matched, but there is nothing to extract.
                return []
            # Steps of the first flow path.
            steps = []
            # Each location in the first thread flow is one step from source to sink.
            for item in flows[0]["threadFlows"][0]["locations"]:
                # The step's location object.
                location = item["location"]
                # Its physical file location.
                p = location["physicalLocation"]
                # Line range of the step.
                region = p.get("region", {})
                # Store a plain dict; the caller turns it into DataFlowStep later.
                steps.append(
                    {
                        # File of the step.
                        "path": p["artifactLocation"]["uri"],
                        # First line of the step.
                        "start_line": region["startLine"],
                        # Last line (defaults to the first line).
                        "end_line": region.get("endLine", region["startLine"]),
                        # CodeQL's description of the step.
                        "message": (location.get("message") or {}).get("text", ""),
                    }
                )
            # Return the steps of the matching result.
            return steps
    # No matching result found.
    return []


# Pick which line ranges of a file to send to the agents, within a size limit.
def _windows(lines_of_interest: set[int], total: int, window: int, max_lines: int) -> tuple[list[range], bool]:
    # Small file: send it whole.
    if total <= max_lines:
        # One range covering every line; nothing truncated.
        return [range(1, total + 1)], False
    # Merged [start, end] windows around each interesting line.
    ranges: list[list[int]] = []
    # Go through the interesting lines in order.
    for line in sorted(lines_of_interest):
        # Window of +/- `window` lines, kept inside the file.
        start, end = max(1, line - window), min(total, line + window)
        # Overlaps or touches the previous window.
        if ranges and start <= ranges[-1][1] + 1:
            # Extend the previous window instead of adding a new one.
            ranges[-1][1] = max(ranges[-1][1], end)
        # Separate window.
        else:
            # Add it.
            ranges.append([start, end])
    # Output ranges and lines used so far. A windowed file is never sent whole.
    out, used, truncated = [], 0, True
    # Add windows until the line budget runs out.
    for start, end in ranges:
        # Budget already used up.
        if used >= max_lines:
            # Remaining windows are dropped.
            truncated = True
            # Stop adding windows.
            break
        # Last line we can still afford.
        limit = start + (max_lines - used) - 1
        # This window is too long for the remaining budget.
        if end > limit:
            # Cut it and remember that we truncated.
            end, truncated = limit, True
        # Keep the (possibly cut) window.
        out.append(range(start, end + 1))
        # Count its lines.
        used += end - start + 1
    # Return the windows and the truncation flag.
    return out, truncated


def _related_lines(path: str, content: list[str], lines: set[int]) -> set[int]:
    """Return import lines and the function that contains an interesting line."""
    extra: set[int] = set()
    if not path.endswith(".py"):
        return extra
    source = "\n".join(content)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return extra
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            extra.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = node.end_lineno or node.lineno
            if any(node.lineno <= line <= end for line in lines):
                extra.update(range(node.lineno, end + 1))
    return extra - lines


def _add_related_tests(builder, repo: str, commit_sha: str, alert_path: str,
                       files: dict, snippets: list) -> bool:
    """Attach a nearby test file when GitHub has one. Missing files are ignored."""
    stem = _stem(alert_path)
    candidates = [f"tests/test_{stem}.py", f"test_{stem}.py", f"tests/{stem}_test.py"]
    truncated = False
    for candidate in candidates:
        if candidate in files or candidate == alert_path:
            continue
        try:
            content = builder.client.get_file(repo, candidate, commit_sha).splitlines()
        except Exception:
            continue
        files[candidate] = content
        wanted = set(range(1, min(len(content), builder.max_lines_per_file) + 1))
        ranges, cut = _windows(wanted, len(content), 0, builder.max_lines_per_file)
        truncated |= cut or len(content) > builder.max_lines_per_file
        for r in ranges:
            snippets.append(CodeSnippet(path=candidate, start_line=r.start, end_line=r.stop - 1,
                                        content="\n".join(content[r.start - 1:r.stop - 1]) + "\n"))
        break
    return truncated


def _stem(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return name[:-3] if name.endswith(".py") else name


# Builds the AlertContext that both agents receive.
class ContextBuilder:
    # Configure the GitHub client and the code window sizes.
    def __init__(self, client: GitHubClient, window: int = 15, max_lines_per_file: int = 200):
        # Used to fetch analyses, SARIF and file contents.
        self.client = client
        # Lines of context before and after each interesting line.
        self.window = window
        # Maximum lines sent per file.
        self.max_lines_per_file = max_lines_per_file

    # Turn one GitHub alert (API JSON) into an AlertContext.
    def build(self, repo: str, alert_data: dict, run_id: str, on: tuple[str, str] | None = None) -> AlertContext:
        # Branch that contains the alert, which stays the base of any pull request.
        base_ref = alert_data["most_recent_instance"]["ref"]
        # Read the alert from another branch when fixes are being stacked there.
        if on is not None:
            branch_ref, sha = on
            found = [i for i in self.client.list_alert_instances(repo, alert_data["number"], ref=branch_ref)
                     if i.get("state") == "open"]
            if not found:
                raise GitHubError(f"autofix unavailable: alert #{alert_data['number']} is already resolved on "
                                  f"{branch_ref.removeprefix('refs/heads/')}")
            instance = next((i for i in found if i.get("commit_sha") == sha), None)
            if instance is None:
                raise GitHubError(f"autofix unavailable: no CodeQL result for alert #{alert_data['number']} "
                                  f"on {sha[:7]}")
            alert_data = {**alert_data, "most_recent_instance": {**instance, "ref": branch_ref}}
        # Convert the alert fields.
        alert = alert_from_api(alert_data)
        # Latest occurrence of the alert.
        instance = alert_data["most_recent_instance"]
        # Commit and branch where the alert was found.
        commit_sha, ref = instance["commit_sha"], instance["ref"]

        # Data-flow steps from SARIF (empty list if unavailable).
        raw_flow = self._data_flow(repo, alert, ref, commit_sha)

        # Lines we must show, per file; start with the alert's own lines.
        interest: dict[str, set[int]] = {alert.location.path: set(range(alert.location.start_line,
                                                                         alert.location.end_line + 1))}
        # Add every data-flow step's lines.
        for step in raw_flow:
            # Add the step's line range for its file.
            interest.setdefault(step["path"], set()).update(range(step["start_line"], step["end_line"] + 1))

        # File contents as lists of lines, reused for data-flow snippets.
        files: dict[str, list[str]] = {}
        # Code windows sent to the agents.
        snippets: list[CodeSnippet] = []
        # Whether any file was cut.
        truncated = False
        # Fetch each relevant file once.
        for path, lines in interest.items():
            # File content at the alert's commit, split into lines.
            content = self.client.get_file(repo, path, commit_sha).splitlines()
            # Keep it for data-flow snippets below.
            files[path] = content
            # Add imports and the enclosing function when they fit the same limits.
            lines.update(_related_lines(path, content, lines))
            # Choose which line ranges to send.
            ranges, cut = _windows(lines, len(content), self.window, self.max_lines_per_file)
            # Remember if anything was cut.
            truncated |= cut
            # One CodeSnippet per range.
            for r in ranges:
                # Add the snippet.
                snippets.append(
                    # Range r covers lines r.start .. r.stop - 1 (1-based).
                    CodeSnippet(path=path, start_line=r.start, end_line=r.stop - 1,
                                # Lists are 0-based, so shift by one.
                                content="\n".join(content[r.start - 1:r.stop - 1]) + "\n")
                )

        # Related tests are optional and stay inside the same per-file limit.
        truncated |= _add_related_tests(self, repo, commit_sha, alert.location.path, files, snippets)

        # Data-flow steps with their code snippets.
        data_flow = []
        # Number the steps from 1.
        for i, step in enumerate(raw_flow, start=1):
            # First step is the source, last is the sink, the rest are intermediate steps.
            kind = "source" if i == 1 else "sink" if i == len(raw_flow) else "step"
            # Lines of the step's file (empty if it was not fetched).
            src = files.get(step["path"], [])
            # Source code of the step's lines.
            snippet = "\n".join(src[step["start_line"] - 1:step["end_line"]]).strip()
            # Build the contract (path, lines and message come from the step dict).
            data_flow.append(DataFlowStep(step=i, kind=kind, snippet=snippet, **step))

        # Assemble the final context.
        return AlertContext(
            # Run, repository and where the alert was found.
            run_id=run_id, repo=repo, base_ref=base_ref, commit_sha=commit_sha, alert=alert,
            # Flow path, code windows and truncation flag.
            data_flow=data_flow, code_context=snippets, context_truncated=truncated,
        )

    # Fetch the SARIF for the alert's commit and extract its data flow; never fails the run.
    def _data_flow(self, repo: str, alert: Alert, ref: str, commit_sha: str) -> list[dict]:
        # Any GitHub error falls back to "no data flow".
        try:
            # Analyses of the alert's branch that scanned the alert's commit.
            analyses = [a for a in self.client.list_analyses(repo, ref=ref) if a.get("commit_sha") == commit_sha]
            # No analysis for that commit.
            if not analyses:
                log.warning("no CodeQL analysis for alert %s on %s; data flow unavailable", alert.number, ref)
                # Continue without data flow.
                return []
            # Newest analysis for the commit.
            latest = max(analyses, key=lambda a: a.get("created_at", ""))
            # Download it as SARIF.
            sarif = self.client.get_analysis_sarif(repo, latest["id"])
        # API error or missing permission.
        except GitHubError as exc:
            # Record why the data flow is missing.
            log.warning("SARIF data flow unavailable for alert %s: %s", alert.number, exc)
            # Continue with code context only.
            return []
        # Find this alert's result in the SARIF and return its steps.
        return extract_data_flow(sarif, alert.rule_id, alert.location.path, alert.location.start_line)
