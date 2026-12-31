"""Build a printable HTML copy of the jury guide for PDF export."""

from __future__ import annotations

from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "SecureFix_AI_Jury_Guide.html"

SHOTS = [
    ("01-overview.png", "Figure 1. Overview screen"),
    ("02-repository.png", "Figure 2. Repository list"),
    ("03-add-repository.png", "Figure 3. Add Repository dialog. The token field stays blank until the user types it."),
    ("04-retrieve.png", "Figure 4. Retrieve existing results"),
    ("05-alerts.png", "Figure 5. Alerts list"),
    ("06-investigation.png", "Figure 6. Investigation of alert 34, SQL injection"),
    ("07-fixes.png", "Figure 7. Fixes review for alert 34, before any new AI Fix"),
    ("08-confirm-fix.png", "Figure 8. Confirmation dialog. Confirm and start fix is the only action that starts AI Fix."),
    ("10-run-progress.png", "Figure 9. Saved run progress for alert 32"),
    ("11-result.png", "Figure 10. Saved result for alert 32, including checks and independent review"),
    ("12-pulls.png", "Figure 11. Pull requests screen"),
    ("13-languages.png", "Figure 12. Languages and validation support"),
    ("09-history.png", "Figure 13. History of retrieval sessions"),
]


def img(name: str, caption: str) -> str:
    return (
        f'<figure><img src="screenshots/{escape(name)}" alt="{escape(caption)}">'
        f"<figcaption>{escape(caption)}</figcaption></figure>"
    )


html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SecureFix AI Jury Guide</title>
<style>
@page {{ size: A4; margin: 16mm; }}
body {{ font: 11.5pt/1.45 Calibri, Segoe UI, sans-serif; color: #122033; }}
h1 {{ color: #1f4e79; font-size: 26px; margin: 0 0 8px; }}
h2 {{ color: #1f4e79; font-size: 18px; margin: 22px 0 8px; page-break-after: avoid; }}
h3 {{ color: #1f4e79; font-size: 15px; margin: 16px 0 6px; }}
p, li {{ margin: 0 0 8px; }}
table {{ border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 10.5pt; }}
th, td {{ border: 1px solid #d5deea; padding: 6px 8px; vertical-align: top; }}
th {{ background: #e7eef6; text-align: left; }}
figure {{ margin: 10px 0 18px; page-break-inside: avoid; }}
img {{ width: 100%; border: 1px solid #d5deea; }}
figcaption {{ text-align: center; color: #5c6b80; font-size: 10pt; margin-top: 6px; }}
.cover {{ text-align: center; margin: 40px 0 28px; }}
.muted {{ color: #5c6b80; }}
</style>
</head>
<body>
<div class="cover">
<h1>SecureFix AI</h1>
<p><strong>Jury Technical Guide and User Manual</strong></p>
<p class="muted">Hackathon presentation document<br>Local dashboard screenshots included</p>
</div>
<p>SecureFix AI reads existing GitHub CodeQL alerts, asks two AI agents to triage and propose a small fix, then proves that fix with non-AI checks before opening a draft pull request. It does not start a CodeQL scan and it never merges code. A person still reviews every draft pull request on GitHub.</p>

<h2>1. Problem and why this design exists</h2>
<p>CodeQL finds vulnerabilities. Fixing them by hand is slow. An AI-only fix is unsafe, because the model can invent a change, hide a finding, break tests, or leave the original alert open.</p>
<p>SecureFix therefore splits the work into five stages:</p>
<ul>
<li>A Review Agent decides whether the alert is real.</li>
<li>A Fix Agent proposes a small change only for a confirmed real issue.</li>
<li>Deterministic code checks the change.</li>
<li>The Review Agent reviews the change again, without seeing the Fix Agent's own explanation.</li>
<li>A person still reviews the draft pull request on GitHub.</li>
</ul>
<p>AI proposes. Code verifies. A human decides. That is the reason for this architecture.</p>

<h2>2. Technology stack</h2>
<table>
<tr><th>Layer</th><th>What is used</th><th>Why it is used</th></tr>
<tr><td>Backend</td><td>Python 3.11+, FastAPI, Uvicorn</td><td>Local API and dashboard server</td></tr>
<tr><td>Frontend</td><td>One file: securefix/web/index.html</td><td>HTML, CSS and JavaScript with no React build step</td></tr>
<tr><td>AI</td><td>OpenAI API, default model gpt-4o</td><td>Structured JSON answers from the two agents</td></tr>
<tr><td>Agent workflow</td><td>LangGraph</td><td>Ordered pipeline: triage, fix, validate, review, draft PR</td></tr>
<tr><td>Contracts</td><td>Pydantic and JSON Schema in schemas/</td><td>Rejects incomplete or illegal agent output</td></tr>
<tr><td>GitHub</td><td>REST API through requests</td><td>Alerts, SARIF, source, branches, commits, draft PRs</td></tr>
<tr><td>Database</td><td>MySQL through PyMySQL, no ORM</td><td>Saved repositories, retrieval sessions, run indexes</td></tr>
<tr><td>Records</td><td>JSON and JSONL in runs/ and retrievals/</td><td>Full audit trail of each alert and retrieval</td></tr>
<tr><td>Settings</td><td>.env through python-dotenv</td><td>OpenAI key, model names, MySQL, limits</td></tr>
<tr><td>Local checks</td><td>Git, Python, Ruff, pytest, Node, ESLint, Jest, PHP, PHPUnit</td><td>Prove the patch before any GitHub write</td></tr>
<tr><td>Tests</td><td>pytest</td><td>Offline tests do not need API keys</td></tr>
</table>
<p>Supporting files: package.json installs ESLint and Jest for JavaScript checks. composer.json installs PHP_CodeSniffer, PHPUnit and PHPStan for PHP checks. The dashboard command binds only to 127.0.0.1.</p>

<h2>3. Architecture</h2>
<p>The live pipeline is:</p>
<ul>
<li>GitHub already has CodeQL alerts.</li>
<li>The dashboard and FastAPI API read those alerts and saved records.</li>
<li>MySQL stores repository and history indexes. JSON files keep the detailed records.</li>
<li>The context builder loads the alert, SARIF data flow and source code.</li>
<li>The Review Agent returns REAL_ISSUE, FALSE_POSITIVE or NEEDS_HUMAN_REVIEW.</li>
<li>Only REAL_ISSUE continues to the Fix Agent.</li>
<li>The Fix Agent returns a small edit list, or CANNOT_FIX.</li>
<li>Eight deterministic checks run.</li>
<li>The Review Agent returns ACCEPTED, REJECTED or REQUIRES_HUMAN_REVIEW.</li>
<li>Only a full pass plus acceptance opens or updates a shared draft pull request.</li>
</ul>
<p>LangGraph in securefix/orchestrator.py is the state machine. After a failed validation or a rejection, it retries the Fix Agent, at most 3 times. Infrastructure errors go to human review and do not consume an attempt. An unaccepted pushed change is reversed with a restore commit. SecureFix does not force-push.</p>

<h3>3.1 Main backend modules</h3>
<table>
<tr><th>File</th><th>Working</th></tr>
<tr><td>securefix/cli.py</td><td>Commands: alerts, triage, run and ui</td></tr>
<tr><td>securefix/api.py</td><td>Dashboard API, repository connect, retrieval, run confirm and start</td></tr>
<tr><td>securefix/config.py</td><td>Loads settings and caps attempts at 3</td></tr>
<tr><td>securefix/github/client.py</td><td>All GitHub REST calls. No merge call exists</td></tr>
<tr><td>securefix/github/context.py</td><td>Builds the alert context the agents see</td></tr>
<tr><td>securefix/github/urls.py</td><td>Accepts owner/repo or an HTTPS GitHub URL</td></tr>
<tr><td>securefix/agents/review_agent.py</td><td>Pre-fix triage and post-fix review</td></tr>
<tr><td>securefix/agents/fix_agent.py</td><td>Turns model edits into a unified diff</td></tr>
<tr><td>securefix/agents/base.py</td><td>Calls the model, validates JSON, allows one repair</td></tr>
<tr><td>securefix/llm.py</td><td>OpenAI JSON client</td></tr>
<tr><td>securefix/validation/policy.py</td><td>File, size and safety rules</td></tr>
<tr><td>securefix/validation/sandbox.py</td><td>Apply, compile, lint and tests</td></tr>
<tr><td>securefix/validation/codeql_verify.py</td><td>Waits for GitHub CodeQL after a push</td></tr>
<tr><td>securefix/validation/runner.py</td><td>Runs the 8 checks in order</td></tr>
<tr><td>securefix/store.py and db.py</td><td>MySQL access</td></tr>
<tr><td>securefix/outcomes.py</td><td>Derives display outcomes without rewriting saved records</td></tr>
<tr><td>securefix/languages.py</td><td>Detects languages and required tools</td></tr>
</table>

<h2>4. Role of GitHub</h2>
<p>GitHub is the source of truth for the repository and the security findings. SecureFix uses GitHub to:</p>
<ul>
<li>Confirm the repository and list existing branches.</li>
<li>Read open CodeQL alerts for the checking branch.</li>
<li>Read SARIF analysis so the agents see the source-to-sink path.</li>
<li>Download source for triage and for local validation.</li>
<li>Push a candidate fix to the Fixing Branch.</li>
<li>Wait for the repository's own CodeQL workflow to analyze that commit.</li>
<li>Check whether the original alert is gone and whether new medium-or-higher alerts appeared.</li>
<li>Open or update one shared draft pull request.</li>
<li>Read pull-request reviews later, so the UI can show human approval and merge state.</li>
</ul>
<p>SecureFix does not start CodeQL. Retrieval only reads alerts GitHub already produced. The target repository must already have CodeQL running, including on the Fixing Branch. Needed token permissions for a full fix path are contents write, pull requests write, actions read, and code scanning alerts read. The API returns only whether a token is set. It never returns the token value.</p>

<h2>5. The two AI agents</h2>
<p>There are two agents. The Review Agent has two jobs.</p>
<h3>5.1 Review Agent: triage</h3>
<p>File: securefix/agents/review_agent.py. Prompt: securefix/prompts/review_agent.md, version review-v2.</p>
<p>Input is the alert, data-flow steps and numbered source. The agent never writes code. Possible verdicts are REAL_ISSUE, FALSE_POSITIVE and NEEDS_HUMAN_REVIEW.</p>
<p>Code then enforces extra rules the model cannot skip:</p>
<ul>
<li>Confidence below 0.7 becomes human review.</li>
<li>Evidence must cite lines the model was actually shown.</li>
<li>REAL_ISSUE needs a summary, exploit scenario and fix strategy.</li>
<li>Allowed files must be files from the alert context.</li>
<li>Invalid JSON twice becomes human review.</li>
</ul>
<h3>5.2 Fix Agent</h3>
<p>File: securefix/agents/fix_agent.py. Prompt: securefix/prompts/fix_agent.md, version fix-v3.</p>
<p>It runs only for REAL_ISSUE. It proposes exact replacements in allowed files. SecureFix, not the model, builds the unified diff. A repeated rejected diff is refused. CANNOT_FIX must include a reason and no edits. On a retry, the agent receives the earlier diff, the failed checks and the reviewer's feedback.</p>
<h3>5.3 Review Agent: post-fix review</h3>
<p>Prompt: securefix/prompts/fix_review.md, version fix-review-v2.</p>
<p>This review happens only after every required check passed. The reviewer sees the original code, the changed code, the diff and the validation report. It does not see the Fix Agent's explanation, so it cannot rubber-stamp the first agent. Decisions are ACCEPTED, REJECTED or REQUIRES_HUMAN_REVIEW. Acceptance is refused unless the review quotes a changed line, explains the reasoning, and cites tests, alert_resolved and no_new_alerts.</p>

<h2>6. The 8 validation checks</h2>
<p>These checks are plain code. A missing, skipped or errored required check is never a pass. The first failed or blocked check stops the rest. Later checks are marked skipped. Nothing is pushed to GitHub until checks 1 to 5 pass.</p>
<table>
<tr><th>#</th><th>Check</th><th>What it proves</th></tr>
<tr><td>1</td><td>policy</td><td>Diff is valid, files are allowed, at most 3 files and 80 changed lines, no suppression comments, no edits to workflows, CodeQL config, tests or lint config, and no deleted function, class or route</td></tr>
<tr><td>2</td><td>sandbox_apply</td><td>The repository is downloaded at the alert commit and the diff applies. The applied code must match the reconstructed change</td></tr>
<tr><td>3</td><td>compile</td><td>Changed files are syntactically valid for their language</td></tr>
<tr><td>4</td><td>ruff</td><td>No new lint findings compared with the original code. Python uses Ruff. JavaScript uses ESLint. PHP uses PHP_CodeSniffer</td></tr>
<tr><td>5</td><td>tests</td><td>Tests that passed before the change still pass. Python uses pytest. JavaScript uses Jest or the project test command. PHP uses PHPUnit</td></tr>
<tr><td>6</td><td>codeql_rescan</td><td>After local checks pass, the fix is committed to the Fixing Branch and GitHub CodeQL analyzes that commit</td></tr>
<tr><td>7</td><td>alert_resolved</td><td>The original alert is no longer open on the Fixing Branch</td></tr>
<tr><td>8</td><td>no_new_alerts</td><td>The branch has no new medium, high or critical alert that the base branch did not have</td></tr>
</table>
<p>Local checks run on the presenter's computer with that user's permissions. Child processes receive an allowlist of environment variables so API keys and tokens are not passed in. Use only trusted repositories.</p>

<h2>7. Languages</h2>
<h3>7.1 Languages used to build SecureFix</h3>
<ul>
<li>Python: backend, agents, validation and tests.</li>
<li>HTML, CSS and JavaScript: dashboard.</li>
<li>SQL: MySQL schema.</li>
<li>Markdown and JSON: prompts, contracts and saved records.</li>
</ul>
<h3>7.2 Languages SecureFix can validate in a target repository</h3>
<ul>
<li>Python: py_compile, Ruff and pytest.</li>
<li>JavaScript and JSX: node --check, a JSX checker, ESLint and tests.</li>
<li>PHP: php -l, PHP_CodeSniffer and PHPUnit.</li>
<li>HTML and CSS: local markup and syntax checks.</li>
</ul>
<p>SecureFix can detect more languages, including TypeScript, Java, C, C++, C#, Go and Ruby. Detection is not the same as fix validation. A changed file outside Python, PHP, JavaScript, HTML and CSS is rejected.</p>

<h2>8. Database and stored records</h2>
<p>MySQL is the index. JSON files are the detailed records.</p>
<table>
<tr><th>Table</th><th>Purpose</th></tr>
<tr><td>sources</td><td>Saved repositories, checking branch, Fixing Branch, validation state and GitHub API URL</td></tr>
<tr><td>app_settings</td><td>Which repository is currently connected</td></tr>
<tr><td>retrieval_sessions</td><td>Each retrieval, status, and whether history saved completely</td></tr>
<tr><td>findings</td><td>Alerts found in a retrieval</td></tr>
<tr><td>remediation_runs</td><td>Saved AI Fix runs and their JSON path</td></tr>
<tr><td>write_failures</td><td>Failed history writes that still need reconciliation</td></tr>
</table>
<p>Two branches are saved per repository:</p>
<ul>
<li>Checking branch: the branch whose CodeQL alerts are read.</li>
<li>Fixing Branch: the existing GitHub branch that receives AI Fix commits and the draft pull request.</li>
</ul>
<p>These must be different. SecureFix lists branches that already exist. The user creates the Fixing Branch on GitHub. Connecting a repository does not write either saved branch. Only Add and Update do. If MySQL is unavailable, repository management and history screens report that the database cannot be reached.</p>

<h2>9. Each screen, with screenshots</h2>
<p>The top bar is the single place for connection status. It shows the connected repository and checking branch, whether AI Fix is authorized, and a Viewing dropdown. Viewing another repository only changes what saved data is displayed. It does not connect, retrieve, or change authorization.</p>

<h3>9.1 Overview</h3>
<p>Purpose: current status and the next safe action.</p>
<ul>
<li>Latest retrieval status.</li>
<li>Getting-started steps: add repository, choose both branches, validate and connect, retrieve, review alerts, review the AI recommendation, draft pull request.</li>
<li>Security metrics: retrieved findings, draft PRs, not-started alerts, saved runs.</li>
<li>Severity bars.</li>
<li>Intelligence rates from saved records only.</li>
<li>Recent retrieval, runs and pull requests.</li>
</ul>
<p>The counts come from the latest verified retrieval and saved run files. SecureFix did not scan.</p>
{img(*SHOTS[0])}

<h3>9.2 Repository</h3>
<p>Purpose: manage saved GitHub repositories.</p>
<ul>
<li>Add a repository with GitHub token, API URL, TARGET_REPO, checking branch and Fixing Branch.</li>
<li>Fetch existing branches into searchable branch pickers.</li>
<li>View, update or delete a saved repository.</li>
<li>Select one repository and use Validate and Connect.</li>
</ul>
<p>Adding or selecting a repository does not connect it. Connecting does not start retrieval or AI Fix. Delete removes SecureFix's saved record. It does not delete the GitHub repository, alerts or pull requests.</p>
{img(*SHOTS[1])}
{img(*SHOTS[2])}

<h3>9.3 Retrieve</h3>
<p>Purpose: read alerts GitHub already has for the connected repository and checking branch.</p>
<p>The page shows the latest retrieval result, alert count, analyses returned, retrieval time and history-save state. The retrieve button is enabled only for the connected repository. If the user is viewing another repository, the page says live retrieval still targets the connected one.</p>
{img(*SHOTS[3])}

<h3>9.4 Alerts</h3>
<p>Purpose: review existing CodeQL alerts.</p>
<p>The table shows alert number, issue, severity, CWE, file and line, and status. The user can search and filter. Selecting alerts does not start a fix. The action sends the selected alerts to the Fixes screen. Statuses include Not started, Running, Draft PR created, False positive, Needs human review and Failed.</p>
{img(*SHOTS[4])}

<h3>9.5 Alert investigation</h3>
<p>Purpose: explain one finding before any fix.</p>
<p>The page shows severity, file, line, AI review state if one exists, the vulnerable code, and the CodeQL path from input to use. Opening this page does not start a fix.</p>
{img(*SHOTS[5])}

<h3>9.6 Fixes</h3>
<p>Purpose: human confirmation before AI Fix.</p>
<p>If no alerts were selected, the page says so. If alerts were selected, it shows the finding, before-and-after code if a previous proposal exists, and Start AI Fix. The user must confirm. Confirmation is bound to the connected repository, checking branch and exact alert list. A used confirmation cannot start a second run. Only one run can be active.</p>
{img(*SHOTS[6])}
{img(*SHOTS[7])}

<h3>9.7 Run progress</h3>
<p>Purpose: show the live pipeline.</p>
<p>For each alert the page shows six steps: read context, triage, generate fix, validate, review, open draft PR. It also shows the attempt number. The run continues if the user leaves the page. The screenshot below is a saved completed run for alert 32.</p>
{img(*SHOTS[8])}

<h3>9.8 Result</h3>
<p>Purpose: separate the AI recommendation from proof and from the human decision.</p>
<ul>
<li>Derived outcome: triage, AI recommendation, validation, independent review, execution, human GitHub decision, pull request, remediation.</li>
<li>What was wrong and how it could be abused.</li>
<li>Before and after code.</li>
<li>Validation checks.</li>
<li>Independent review.</li>
<li>Whether a draft pull request exists.</li>
</ul>
<p>A finished run or a draft pull request is not treated as a fixed vulnerability. Human approval and merge stay Unknown until GitHub returns that data.</p>
{img(*SHOTS[9])}

<h3>9.9 Pull requests</h3>
<p>Purpose: show saved draft pull requests.</p>
<p>For each pull request the page shows AI accepted, lookup status, human approved, draft and merged. SecureFix never merges. A person reviews the pull request on GitHub. Lookup, draft and merge can stay Unknown when GitHub lookup is unavailable.</p>
{img(*SHOTS[10])}

<h3>9.10 Languages</h3>
<p>Purpose: show what the viewed repository contains and which validation tools are available. Supported languages are marked separately from languages that are detected only.</p>
{img(*SHOTS[11])}

<h3>9.11 History</h3>
<p>Purpose: saved retrieval sessions and remediation runs, including incomplete history saves. A history row is complete only after verification.</p>
{img(*SHOTS[12])}

<h2>10. User guide</h2>
<h3>10.1 Setup</h3>
<ul>
<li>Create a virtual environment and install dependencies.</li>
<li>Copy .env.example to .env and set OPENAI_API_KEY, model names and MySQL settings.</li>
<li>Create the MySQL database and apply sql/securefix.sql.</li>
<li>On GitHub, enable CodeQL for the target repository. Create a Fixing Branch that is different from the checking branch. Make sure CodeQL also runs on the Fixing Branch.</li>
<li>Start the dashboard with securefix ui and open the local address printed by the command.</li>
</ul>
<h3>10.2 Normal flow</h3>
<ul>
<li>Open Repository.</li>
<li>Add the repository. Enter the GitHub token, keep the GitHub API URL, enter owner/repo, fetch branches, choose the checking branch and the Fixing Branch, then save.</li>
<li>Select that repository and click Validate and Connect.</li>
<li>Open Retrieve and retrieve existing alerts.</li>
<li>Open Alerts, inspect findings, and select the ones to review.</li>
<li>Open Fixes, read each finding, then confirm AI Fix only if the repository is authorized.</li>
<li>Watch run progress.</li>
<li>Open the result. Check the finding, the proposed change, the 8 checks and the independent review.</li>
<li>Open the draft pull request on GitHub. A person reviews and merges, or requests changes. SecureFix does not merge.</li>
</ul>
<h3>10.3 Safety rules</h3>
<ul>
<li>Retrieval is read-only and does not scan.</li>
<li>Selecting a repository does not connect it.</li>
<li>Viewing a repository does not change the connected one.</li>
<li>AI Fix is refused unless a repository is connected and both branches are saved and different.</li>
<li>The Fix Agent never decides that its own fix is valid.</li>
<li>A draft pull request is not a merge and not a completed fix.</li>
<li>Failed or unaccepted pushes are reversed without force-push.</li>
<li>Secrets are masked in API errors and saved records.</li>
</ul>
<h3>10.4 Commands</h3>
<p>securefix alerts<br>securefix triage --context schemas/examples/alert_context.json<br>securefix run --alert 34<br>securefix ui --port 8070<br>pytest</p>
<p>pytest does not need API keys. The suite covers agents, policy, sandbox, CodeQL verification, the orchestrator, the API, repository screens and offline end-to-end runs.</p>

<h2>11. Suggested jury demo, about 5 minutes</h2>
<ul>
<li>Problem: CodeQL finds issues; AI fixes are unsafe without triage and independent proof.</li>
<li>Architecture: two agents, 8 checks, draft pull request, human merge.</li>
<li>Repository: show checking branch and Fixing Branch, then Validate and Connect.</li>
<li>Retrieve and Alerts: show that the alerts match GitHub's Security tab.</li>
<li>One finding: open a SQL injection or similar alert and show the data-flow path.</li>
<li>Fix result from a saved run if a live run is slow: before and after, all checks, review quote, draft pull request link.</li>
<li>Close: SecureFix never merges, and a person still owns the final decision.</li>
</ul>
<p>If the live model or GitHub write is slow, use History and a previously saved result. Do not present a draft pull request as a completed fix.</p>

<h2>12. Honest limits</h2>
<ul>
<li>The dashboard is local only.</li>
<li>Local validation runs with the presenter's user permissions, so only trusted repositories should be used.</li>
<li>Local execution was exercised on Windows.</li>
<li>SecureFix does not start CodeQL. If the repository has no CodeQL workflow on the Fixing Branch, the rescan checks cannot pass.</li>
<li>Fix validation is limited to Python, PHP, JavaScript, HTML and CSS.</li>
<li>Human review remains mandatory even after every automated check passes.</li>
</ul>
</body>
</html>
"""

OUT.write_text(html, encoding="utf-8")
print(OUT)
