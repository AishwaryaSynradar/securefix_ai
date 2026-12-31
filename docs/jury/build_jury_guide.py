"""Build the SecureFix AI jury guide as Word and leave PDF conversion to Word."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
SHOTS = ROOT / "screenshots"
OUT = ROOT / "SecureFix_AI_Jury_Guide.docx"


def set_run_font(run, size=11, bold=False, color=None):
    run.font.name = "Calibri"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    run.font.size = Pt(size)
    run.bold = bold
    if color:
        run.font.color.rgb = RGBColor(*color)


def add_heading(doc, text, level=1):
    heading = doc.add_heading(text, level=level)
    for run in heading.runs:
        run.font.color.rgb = RGBColor(0x1F, 0x4E, 0x79)
    return heading


def add_para(doc, text, *, bold=False, size=11, space_after=8):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.space_before = Pt(0)
    run = p.add_run(text)
    set_run_font(run, size=size, bold=bold)
    return p


def add_bullets(doc, items):
    for item in items:
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.space_after = Pt(3)
        run = p.add_run(item)
        set_run_font(run)


def add_table(doc, headers, rows):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(header)
        set_run_font(run, bold=True, size=10, color=(0x1F, 0x4E, 0x79))
    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = table.rows[r].cells[c]
            cell.text = ""
            run = cell.paragraphs[0].add_run(value)
            set_run_font(run, size=10)
    doc.add_paragraph()


def add_shot(doc, filename, caption):
    path = SHOTS / filename
    if not path.exists():
        add_para(doc, f"Screenshot missing: {filename}", bold=True)
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    run.add_picture(str(path), width=Inches(6.4))
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(12)
    run = cap.add_run(caption)
    set_run_font(run, size=10, bold=True, color=(0x5C, 0x6B, 0x80))


def build():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Inches(0.8)
    section.bottom_margin = Inches(0.8)
    section.left_margin = Inches(0.85)
    section.right_margin = Inches(0.85)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("SecureFix AI")
    set_run_font(run, size=28, bold=True, color=(0x1F, 0x4E, 0x79))

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run("Jury Technical Guide and User Manual")
    set_run_font(run, size=16, bold=True)

    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = meta.add_run("Hackathon presentation document\nLocal dashboard screenshots included")
    set_run_font(run, size=12, color=(0x5C, 0x6B, 0x80))

    add_para(
        doc,
        "SecureFix AI reads existing GitHub CodeQL alerts, asks two AI agents to triage and propose a small fix, "
        "then proves that fix with non-AI checks before opening a draft pull request. It does not start a CodeQL scan "
        "and it never merges code. A person still reviews every draft pull request on GitHub.",
    )

    add_heading(doc, "1. Problem and why this design exists", 1)
    add_para(
        doc,
        "CodeQL finds vulnerabilities. Fixing them by hand is slow. An AI-only fix is unsafe, because the model can "
        "invent a change, hide a finding, break tests, or leave the original alert open.",
    )
    add_para(doc, "SecureFix therefore splits the work into five stages:")
    add_bullets(
        doc,
        [
            "A Review Agent decides whether the alert is real.",
            "A Fix Agent proposes a small change only for a confirmed real issue.",
            "Deterministic code checks the change.",
            "The Review Agent reviews the change again, without seeing the Fix Agent's own explanation.",
            "A person still reviews the draft pull request on GitHub.",
        ],
    )
    add_para(doc, "AI proposes. Code verifies. A human decides. That is the reason for this architecture.")

    add_heading(doc, "2. Technology stack", 1)
    add_table(
        doc,
        ["Layer", "What is used", "Why it is used"],
        [
            ["Backend", "Python 3.11+, FastAPI, Uvicorn", "Local API and dashboard server"],
            ["Frontend", "One file: securefix/web/index.html", "HTML, CSS and JavaScript with no React build step"],
            ["AI", "OpenAI API, default model gpt-4o", "Structured JSON answers from the two agents"],
            ["Agent workflow", "LangGraph", "Ordered pipeline: triage, fix, validate, review, draft PR"],
            ["Contracts", "Pydantic and JSON Schema in schemas/", "Rejects incomplete or illegal agent output"],
            ["GitHub", "REST API through requests", "Alerts, SARIF, source, branches, commits, draft PRs"],
            ["Database", "MySQL through PyMySQL, no ORM", "Saved repositories, retrieval sessions, run indexes"],
            ["Records", "JSON and JSONL in runs/ and retrievals/", "Full audit trail of each alert and retrieval"],
            ["Settings", ".env through python-dotenv", "OpenAI key, model names, MySQL, limits"],
            ["Local checks", "Git, Python, Ruff, pytest, Node, ESLint, Jest, PHP, PHPUnit", "Prove the patch before any GitHub write"],
            ["Tests", "pytest", "Offline tests do not need API keys"],
        ],
    )
    add_para(
        doc,
        "Supporting files: package.json installs ESLint and Jest for JavaScript checks. composer.json installs "
        "PHP_CodeSniffer, PHPUnit and PHPStan for PHP checks. The dashboard command binds only to 127.0.0.1.",
    )

    add_heading(doc, "3. Architecture", 1)
    add_para(doc, "The live pipeline is:")
    add_bullets(
        doc,
        [
            "GitHub already has CodeQL alerts.",
            "The dashboard and FastAPI API read those alerts and saved records.",
            "MySQL stores repository and history indexes. JSON files keep the detailed records.",
            "The context builder loads the alert, SARIF data flow and source code.",
            "The Review Agent returns REAL_ISSUE, FALSE_POSITIVE or NEEDS_HUMAN_REVIEW.",
            "Only REAL_ISSUE continues to the Fix Agent.",
            "The Fix Agent returns a small edit list, or CANNOT_FIX.",
            "Eight deterministic checks run.",
            "The Review Agent returns ACCEPTED, REJECTED or REQUIRES_HUMAN_REVIEW.",
            "Only a full pass plus acceptance opens or updates a shared draft pull request.",
        ],
    )
    add_para(
        doc,
        "LangGraph in securefix/orchestrator.py is the state machine. After a failed validation or a rejection, "
        "it retries the Fix Agent, at most 3 times. Infrastructure errors go to human review and do not consume "
        "an attempt. An unaccepted pushed change is reversed with a restore commit. SecureFix does not force-push.",
    )

    add_heading(doc, "3.1 Main backend modules", 2)
    add_table(
        doc,
        ["File", "Working"],
        [
            ["securefix/cli.py", "Commands: alerts, triage, run and ui"],
            ["securefix/api.py", "Dashboard API, repository connect, retrieval, run confirm and start"],
            ["securefix/config.py", "Loads settings and caps attempts at 3"],
            ["securefix/github/client.py", "All GitHub REST calls. No merge call exists"],
            ["securefix/github/context.py", "Builds the alert context the agents see"],
            ["securefix/github/urls.py", "Accepts owner/repo or an HTTPS GitHub URL"],
            ["securefix/agents/review_agent.py", "Pre-fix triage and post-fix review"],
            ["securefix/agents/fix_agent.py", "Turns model edits into a unified diff"],
            ["securefix/agents/base.py", "Calls the model, validates JSON, allows one repair"],
            ["securefix/llm.py", "OpenAI JSON client"],
            ["securefix/validation/policy.py", "File, size and safety rules"],
            ["securefix/validation/sandbox.py", "Apply, compile, lint and tests"],
            ["securefix/validation/codeql_verify.py", "Waits for GitHub CodeQL after a push"],
            ["securefix/validation/runner.py", "Runs the 8 checks in order"],
            ["securefix/store.py and db.py", "MySQL access"],
            ["securefix/outcomes.py", "Derives display outcomes without rewriting saved records"],
            ["securefix/languages.py", "Detects languages and required tools"],
        ],
    )

    add_heading(doc, "4. Role of GitHub", 1)
    add_para(doc, "GitHub is the source of truth for the repository and the security findings. SecureFix uses GitHub to:")
    add_bullets(
        doc,
        [
            "Confirm the repository and list existing branches.",
            "Read open CodeQL alerts for the checking branch.",
            "Read SARIF analysis so the agents see the source-to-sink path.",
            "Download source for triage and for local validation.",
            "Push a candidate fix to the Fixing Branch.",
            "Wait for the repository's own CodeQL workflow to analyze that commit.",
            "Check whether the original alert is gone and whether new medium-or-higher alerts appeared.",
            "Open or update one shared draft pull request.",
            "Read pull-request reviews later, so the UI can show human approval and merge state.",
        ],
    )
    add_para(
        doc,
        "SecureFix does not start CodeQL. Retrieval only reads alerts GitHub already produced. The target repository "
        "must already have CodeQL running, including on the Fixing Branch. Needed token permissions for a full fix path "
        "are contents write, pull requests write, actions read, and code scanning alerts read. The API returns only "
        "whether a token is set. It never returns the token value.",
    )

    add_heading(doc, "5. The two AI agents", 1)
    add_para(doc, "There are two agents. The Review Agent has two jobs.")

    add_heading(doc, "5.1 Review Agent: triage", 2)
    add_para(doc, "File: securefix/agents/review_agent.py. Prompt: securefix/prompts/review_agent.md, version review-v2.")
    add_para(
        doc,
        "Input is the alert, data-flow steps and numbered source. The agent never writes code. Possible verdicts are "
        "REAL_ISSUE, FALSE_POSITIVE and NEEDS_HUMAN_REVIEW.",
    )
    add_para(doc, "Code then enforces extra rules the model cannot skip:")
    add_bullets(
        doc,
        [
            "Confidence below 0.7 becomes human review.",
            "Evidence must cite lines the model was actually shown.",
            "REAL_ISSUE needs a summary, exploit scenario and fix strategy.",
            "Allowed files must be files from the alert context.",
            "Invalid JSON twice becomes human review.",
        ],
    )

    add_heading(doc, "5.2 Fix Agent", 2)
    add_para(doc, "File: securefix/agents/fix_agent.py. Prompt: securefix/prompts/fix_agent.md, version fix-v3.")
    add_para(
        doc,
        "It runs only for REAL_ISSUE. It proposes exact replacements in allowed files. SecureFix, not the model, "
        "builds the unified diff. A repeated rejected diff is refused. CANNOT_FIX must include a reason and no edits. "
        "On a retry, the agent receives the earlier diff, the failed checks and the reviewer's feedback.",
    )

    add_heading(doc, "5.3 Review Agent: post-fix review", 2)
    add_para(doc, "Prompt: securefix/prompts/fix_review.md, version fix-review-v2.")
    add_para(
        doc,
        "This review happens only after every required check passed. The reviewer sees the original code, the changed "
        "code, the diff and the validation report. It does not see the Fix Agent's explanation, so it cannot rubber-stamp "
        "the first agent. Decisions are ACCEPTED, REJECTED or REQUIRES_HUMAN_REVIEW. Acceptance is refused unless the "
        "review quotes a changed line, explains the reasoning, and cites tests, alert_resolved and no_new_alerts.",
    )

    add_heading(doc, "6. The 8 validation checks", 1)
    add_para(
        doc,
        "These checks are plain code. A missing, skipped or errored required check is never a pass. The first failed "
        "or blocked check stops the rest. Later checks are marked skipped. Nothing is pushed to GitHub until checks 1 to 5 pass.",
    )
    add_table(
        doc,
        ["#", "Check", "What it proves"],
        [
            ["1", "policy", "Diff is valid, files are allowed, at most 3 files and 80 changed lines, no suppression comments, no edits to workflows, CodeQL config, tests or lint config, and no deleted function, class or route"],
            ["2", "sandbox_apply", "The repository is downloaded at the alert commit and the diff applies. The applied code must match the reconstructed change"],
            ["3", "compile", "Changed files are syntactically valid for their language"],
            ["4", "ruff", "No new lint findings compared with the original code. Python uses Ruff. JavaScript uses ESLint. PHP uses PHP_CodeSniffer"],
            ["5", "tests", "Tests that passed before the change still pass. Python uses pytest. JavaScript uses Jest or the project test command. PHP uses PHPUnit"],
            ["6", "codeql_rescan", "After local checks pass, the fix is committed to the Fixing Branch and GitHub CodeQL analyzes that commit"],
            ["7", "alert_resolved", "The original alert is no longer open on the Fixing Branch"],
            ["8", "no_new_alerts", "The branch has no new medium, high or critical alert that the base branch did not have"],
        ],
    )
    add_para(
        doc,
        "Local checks run on the presenter's computer with that user's permissions. Child processes receive an allowlist "
        "of environment variables so API keys and tokens are not passed in. Use only trusted repositories.",
    )

    add_heading(doc, "7. Languages", 1)
    add_heading(doc, "7.1 Languages used to build SecureFix", 2)
    add_bullets(
        doc,
        [
            "Python: backend, agents, validation and tests.",
            "HTML, CSS and JavaScript: dashboard.",
            "SQL: MySQL schema.",
            "Markdown and JSON: prompts, contracts and saved records.",
        ],
    )
    add_heading(doc, "7.2 Languages SecureFix can validate in a target repository", 2)
    add_bullets(
        doc,
        [
            "Python: py_compile, Ruff and pytest.",
            "JavaScript and JSX: node --check, a JSX checker, ESLint and tests.",
            "PHP: php -l, PHP_CodeSniffer and PHPUnit.",
            "HTML and CSS: local markup and syntax checks.",
        ],
    )
    add_para(
        doc,
        "SecureFix can detect more languages, including TypeScript, Java, C, C++, C#, Go and Ruby. Detection is not "
        "the same as fix validation. A changed file outside Python, PHP, JavaScript, HTML and CSS is rejected.",
    )

    add_heading(doc, "8. Database and stored records", 1)
    add_para(doc, "MySQL is the index. JSON files are the detailed records.")
    add_table(
        doc,
        ["Table", "Purpose"],
        [
            ["sources", "Saved repositories, checking branch, Fixing Branch, validation state and GitHub API URL"],
            ["app_settings", "Which repository is currently connected"],
            ["retrieval_sessions", "Each retrieval, status, and whether history saved completely"],
            ["findings", "Alerts found in a retrieval"],
            ["remediation_runs", "Saved AI Fix runs and their JSON path"],
            ["write_failures", "Failed history writes that still need reconciliation"],
        ],
    )
    add_para(doc, "Two branches are saved per repository:")
    add_bullets(
        doc,
        [
            "Checking branch: the branch whose CodeQL alerts are read.",
            "Fixing Branch: the existing GitHub branch that receives AI Fix commits and the draft pull request.",
        ],
    )
    add_para(
        doc,
        "These must be different. SecureFix lists branches that already exist. The user creates the Fixing Branch on "
        "GitHub. Connecting a repository does not write either saved branch. Only Add and Update do. If MySQL is "
        "unavailable, repository management and history screens report that the database cannot be reached.",
    )

    add_heading(doc, "9. Each screen, with screenshots", 1)
    add_para(
        doc,
        "The top bar is the single place for connection status. It shows the connected repository and checking branch, "
        "whether AI Fix is authorized, and a Viewing dropdown. Viewing another repository only changes what saved data "
        "is displayed. It does not connect, retrieve, or change authorization.",
    )

    add_heading(doc, "9.1 Overview", 2)
    add_para(doc, "Purpose: current status and the next safe action.")
    add_bullets(
        doc,
        [
            "Latest retrieval status.",
            "Getting-started steps: add repository, choose both branches, validate and connect, retrieve, review alerts, review the AI recommendation, draft pull request.",
            "Security metrics: retrieved findings, draft PRs, not-started alerts, saved runs.",
            "Severity bars.",
            "Intelligence rates from saved records only.",
            "Recent retrieval, runs and pull requests.",
        ],
    )
    add_para(doc, "The counts come from the latest verified retrieval and saved run files. SecureFix did not scan.")
    add_shot(doc, "01-overview.png", "Figure 1. Overview screen")

    add_heading(doc, "9.2 Repository", 2)
    add_para(doc, "Purpose: manage saved GitHub repositories.")
    add_bullets(
        doc,
        [
            "Add a repository with GitHub token, API URL, TARGET_REPO, checking branch and Fixing Branch.",
            "Fetch existing branches into searchable branch pickers.",
            "View, update or delete a saved repository.",
            "Select one repository and use Validate and Connect.",
        ],
    )
    add_para(
        doc,
        "Adding or selecting a repository does not connect it. Connecting does not start retrieval or AI Fix. "
        "Delete removes SecureFix's saved record. It does not delete the GitHub repository, alerts or pull requests.",
    )
    add_shot(doc, "02-repository.png", "Figure 2. Repository list")
    add_shot(doc, "03-add-repository.png", "Figure 3. Add Repository dialog. The token field stays blank until the user types it.")

    add_heading(doc, "9.3 Retrieve", 2)
    add_para(doc, "Purpose: read alerts GitHub already has for the connected repository and checking branch.")
    add_para(
        doc,
        "The page shows the latest retrieval result, alert count, analyses returned, retrieval time and history-save "
        "state. The retrieve button is enabled only for the connected repository. If the user is viewing another "
        "repository, the page says live retrieval still targets the connected one.",
    )
    add_shot(doc, "04-retrieve.png", "Figure 4. Retrieve existing results")

    add_heading(doc, "9.4 Alerts", 2)
    add_para(doc, "Purpose: review existing CodeQL alerts.")
    add_para(
        doc,
        "The table shows alert number, issue, severity, CWE, file and line, and status. The user can search and filter. "
        "Selecting alerts does not start a fix. The action sends the selected alerts to the Fixes screen. Statuses "
        "include Not started, Running, Draft PR created, False positive, Needs human review and Failed.",
    )
    add_shot(doc, "05-alerts.png", "Figure 5. Alerts list")

    add_heading(doc, "9.5 Alert investigation", 2)
    add_para(doc, "Purpose: explain one finding before any fix.")
    add_para(
        doc,
        "The page shows severity, file, line, AI review state if one exists, the vulnerable code, and the CodeQL path "
        "from input to use. Opening this page does not start a fix.",
    )
    add_shot(doc, "06-investigation.png", "Figure 6. Investigation of alert 34, SQL injection")

    add_heading(doc, "9.6 Fixes", 2)
    add_para(doc, "Purpose: human confirmation before AI Fix.")
    add_para(
        doc,
        "If no alerts were selected, the page says so. If alerts were selected, it shows the finding, before-and-after "
        "code if a previous proposal exists, and Start AI Fix. The user must confirm. Confirmation is bound to the "
        "connected repository, checking branch and exact alert list. A used confirmation cannot start a second run. "
        "Only one run can be active.",
    )
    add_shot(doc, "07-fixes.png", "Figure 7. Fixes review for alert 34, before any new AI Fix")
    add_shot(doc, "08-confirm-fix.png", "Figure 8. Confirmation dialog. Confirm and start fix is the only action that starts AI Fix.")

    add_heading(doc, "9.7 Run progress", 2)
    add_para(doc, "Purpose: show the live pipeline.")
    add_para(
        doc,
        "For each alert the page shows six steps: read context, triage, generate fix, validate, review, open draft PR. "
        "It also shows the attempt number. The run continues if the user leaves the page. The screenshot below is a "
        "saved completed run for alert 32.",
    )
    add_shot(doc, "10-run-progress.png", "Figure 9. Saved run progress for alert 32")

    add_heading(doc, "9.8 Result", 2)
    add_para(doc, "Purpose: separate the AI recommendation from proof and from the human decision.")
    add_bullets(
        doc,
        [
            "Derived outcome: triage, AI recommendation, validation, independent review, execution, human GitHub decision, pull request, remediation.",
            "What was wrong and how it could be abused.",
            "Before and after code.",
            "Validation checks.",
            "Independent review.",
            "Whether a draft pull request exists.",
        ],
    )
    add_para(
        doc,
        "A finished run or a draft pull request is not treated as a fixed vulnerability. Human approval and merge stay "
        "Unknown until GitHub returns that data.",
    )
    add_shot(doc, "11-result.png", "Figure 10. Saved result for alert 32, including checks and independent review")

    add_heading(doc, "9.9 Pull requests", 2)
    add_para(doc, "Purpose: show saved draft pull requests.")
    add_para(
        doc,
        "For each pull request the page shows AI accepted, lookup status, human approved, draft and merged. SecureFix "
        "never merges. A person reviews the pull request on GitHub. Lookup, draft and merge can stay Unknown when GitHub "
        "lookup is unavailable.",
    )
    add_shot(doc, "12-pulls.png", "Figure 11. Pull requests screen")

    add_heading(doc, "9.10 Languages", 2)
    add_para(
        doc,
        "Purpose: show what the viewed repository contains and which validation tools are available. Supported languages "
        "are marked separately from languages that are detected only.",
    )
    add_shot(doc, "13-languages.png", "Figure 12. Languages and validation support")

    add_heading(doc, "9.11 History", 2)
    add_para(
        doc,
        "Purpose: saved retrieval sessions and remediation runs, including incomplete history saves. A history row is "
        "complete only after verification.",
    )
    add_shot(doc, "09-history.png", "Figure 13. History of retrieval sessions")

    add_heading(doc, "10. User guide", 1)
    add_heading(doc, "10.1 Setup", 2)
    add_bullets(
        doc,
        [
            "Create a virtual environment and install dependencies.",
            "Copy .env.example to .env and set OPENAI_API_KEY, model names and MySQL settings.",
            "Create the MySQL database and apply sql/securefix.sql.",
            "On GitHub, enable CodeQL for the target repository. Create a Fixing Branch that is different from the checking branch. Make sure CodeQL also runs on the Fixing Branch.",
            "Start the dashboard with securefix ui and open the local address printed by the command.",
        ],
    )
    add_heading(doc, "10.2 Normal flow", 2)
    add_bullets(
        doc,
        [
            "Open Repository.",
            "Add the repository. Enter the GitHub token, keep the GitHub API URL, enter owner/repo, fetch branches, choose the checking branch and the Fixing Branch, then save.",
            "Select that repository and click Validate and Connect.",
            "Open Retrieve and retrieve existing alerts.",
            "Open Alerts, inspect findings, and select the ones to review.",
            "Open Fixes, read each finding, then confirm AI Fix only if the repository is authorized.",
            "Watch run progress.",
            "Open the result. Check the finding, the proposed change, the 8 checks and the independent review.",
            "Open the draft pull request on GitHub. A person reviews and merges, or requests changes. SecureFix does not merge.",
        ],
    )
    add_heading(doc, "10.3 Safety rules", 2)
    add_bullets(
        doc,
        [
            "Retrieval is read-only and does not scan.",
            "Selecting a repository does not connect it.",
            "Viewing a repository does not change the connected one.",
            "AI Fix is refused unless a repository is connected and both branches are saved and different.",
            "The Fix Agent never decides that its own fix is valid.",
            "A draft pull request is not a merge and not a completed fix.",
            "Failed or unaccepted pushes are reversed without force-push.",
            "Secrets are masked in API errors and saved records.",
        ],
    )
    add_heading(doc, "10.4 Commands", 2)
    add_para(doc, "securefix alerts")
    add_para(doc, "securefix triage --context schemas/examples/alert_context.json")
    add_para(doc, "securefix run --alert 34")
    add_para(doc, "securefix ui --port 8070")
    add_para(doc, "pytest")
    add_para(doc, "pytest does not need API keys. The suite covers agents, policy, sandbox, CodeQL verification, the orchestrator, the API, repository screens and offline end-to-end runs.")

    add_heading(doc, "11. Suggested jury demo, about 5 minutes", 1)
    add_bullets(
        doc,
        [
            "Problem: CodeQL finds issues; AI fixes are unsafe without triage and independent proof.",
            "Architecture: two agents, 8 checks, draft pull request, human merge.",
            "Repository: show checking branch and Fixing Branch, then Validate and Connect.",
            "Retrieve and Alerts: show that the alerts match GitHub's Security tab.",
            "One finding: open a SQL injection or similar alert and show the data-flow path.",
            "Fix result from a saved run if a live run is slow: before and after, all checks, review quote, draft pull request link.",
            "Close: SecureFix never merges, and a person still owns the final decision.",
        ],
    )
    add_para(doc, "If the live model or GitHub write is slow, use History and a previously saved result. Do not present a draft pull request as a completed fix.")

    add_heading(doc, "12. Honest limits", 1)
    add_bullets(
        doc,
        [
            "The dashboard is local only.",
            "Local validation runs with the presenter's user permissions, so only trusted repositories should be used.",
            "Local execution was exercised on Windows.",
            "SecureFix does not start CodeQL. If the repository has no CodeQL workflow on the Fixing Branch, the rescan checks cannot pass.",
            "Fix validation is limited to Python, PHP, JavaScript, HTML and CSS.",
            "Human review remains mandatory even after every automated check passes.",
        ],
    )

    doc.save(OUT)
    print(OUT)


if __name__ == "__main__":
    build()
