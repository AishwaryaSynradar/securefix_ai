"""Read-only remediation outcomes derived from saved records and GitHub lookup data."""

from __future__ import annotations

REQUIRED_CHECKS = (
    "policy", "sandbox_apply", "compile", "ruff", "tests",
    "codeql_rescan", "alert_resolved", "no_new_alerts",
)
UNAVAILABLE_CHECKS = {"ERROR", "NOT_CONFIGURED", "PENDING", "RUNNING", "NEEDS_HUMAN_REVIEW", "SKIPPED"}
EXECUTION_ERRORS = (
    "Unexpected error", "Review Agent error", "Fix Agent error", "Post-fix review error",
    "Could not read the alert context:", "PR creation failed",
)


def validation_outcome(report) -> dict:
    checks = report.get("checks") if isinstance(report, dict) and isinstance(report.get("checks"), list) else []
    found = {}
    for check in checks:
        if isinstance(check, dict) and isinstance(check.get("name"), str):
            found[check["name"]] = check.get("status")
    missing = [name for name in REQUIRED_CHECKS if name not in found]
    unavailable = [name for name in REQUIRED_CHECKS if found.get(name) in UNAVAILABLE_CHECKS]
    failed = [name for name in REQUIRED_CHECKS if found.get(name) == "FAILED"]
    if not isinstance(report, dict):
        status = "unavailable"
    elif missing or unavailable:
        status = "unavailable"
    elif failed or report.get("overall") == "FAILED":
        status = "failed"
    elif all(found.get(name) == "PASSED" for name in REQUIRED_CHECKS) and report.get("overall") == "PASSED":
        status = "passed"
    else:
        status = "unavailable"
    return {
        "status": status,
        "overall": report.get("overall") if isinstance(report, dict) else None,
        "missing_checks": missing,
        "unavailable_checks": unavailable,
        "failed_checks": failed,
    }


def _last_attempt(record: dict) -> dict:
    attempts = record.get("attempts") if isinstance(record.get("attempts"), list) else []
    last = attempts[-1] if attempts else {}
    return last if isinstance(last, dict) else {}


def execution_result(record: dict, validation: dict) -> str:
    reason = record.get("status_reason") if isinstance(record.get("status_reason"), str) else ""
    final = record.get("final_status")
    if not record.get("finished_at") and not final:
        return "interrupted"
    if reason.startswith("Validation infrastructure") or (
            final == "NEEDS_HUMAN_REVIEW" and validation.get("status") == "unavailable"):
        return "unavailable_validation"
    if reason.startswith("Validation failed") or validation.get("status") == "failed":
        return "validation_failure"
    if any(reason.startswith(prefix) for prefix in EXECUTION_ERRORS):
        return "execution_failure"
    if final == "NEEDS_HUMAN_REVIEW":
        return "needs_human_review"
    if final in {"PR_CREATED", "FALSE_POSITIVE", "FAILED"}:
        return "completed"
    return "unknown"


def remediation_outcome(final_status) -> str:
    return {
        "PR_CREATED": "draft_pr_created",
        "FALSE_POSITIVE": "not_a_vulnerability",
        "NEEDS_HUMAN_REVIEW": "needs_human_review",
        "FAILED": "not_remediated",
    }.get(final_status, "unknown")


def derive_record_outcome(record: dict) -> dict:
    last = _last_attempt(record)
    proposal = last.get("fix_proposal") if isinstance(last.get("fix_proposal"), dict) else {}
    review = last.get("review") if isinstance(last.get("review"), dict) else {}
    triage = record.get("triage") if isinstance(record.get("triage"), dict) else {}
    validation = validation_outcome(last.get("validation_report"))
    final = record.get("final_status")
    return {
        "triage_outcome": triage.get("verdict") or "unavailable",
        "ai_recommendation": proposal.get("status") or "none",
        "validation_outcome": validation,
        "independent_review": review.get("decision") or "not_run",
        "execution_result": execution_result(record, validation),
        "final_status": final,
        "remediation_outcome": remediation_outcome(final),
        "human_github_decision": "unknown",
        "pull_request": "draft_recorded" if isinstance(record.get("pr"), dict) else "none",
        "note": "A finished run or a draft pull request is not a fixed vulnerability.",
    }


def _review_order(review: dict) -> tuple:
    submitted = review.get("submitted_at") if isinstance(review.get("submitted_at"), str) else ""
    ident = review.get("id") if isinstance(review.get("id"), int) and not isinstance(review.get("id"), bool) else 0
    return submitted, ident


def interpret_reviews(reviews, head_sha: str | None = None) -> dict:
    if not isinstance(reviews, list):
        return {"human_approved": None, "reviewer": None, "reviewed_at": None, "review_state": None}
    current = []
    for review in reviews:
        if not isinstance(review, dict):
            continue
        state = review.get("state")
        if state == "DISMISSED":
            continue
        commit_id = review.get("commit_id")
        if isinstance(head_sha, str) and head_sha and isinstance(commit_id, str) and commit_id and commit_id != head_sha:
            continue
        current.append(review)
    current.sort(key=_review_order)
    decisive = None
    for review in current:
        if review.get("state") in {"APPROVED", "CHANGES_REQUESTED"}:
            decisive = review
    if decisive is None:
        return {"human_approved": None, "reviewer": None, "reviewed_at": None, "review_state": None}
    user = decisive.get("user") if isinstance(decisive.get("user"), dict) else {}
    login = user.get("login") if isinstance(user.get("login"), str) and user.get("login") else None
    submitted = decisive.get("submitted_at") if isinstance(decisive.get("submitted_at"), str) else None
    return {
        "human_approved": decisive.get("state") == "APPROVED",
        "reviewer": login,
        "reviewed_at": submitted,
        "review_state": decisive.get("state"),
    }


def interpret_pull(remote: dict | None, reviews, lookup_error: str = "") -> dict:
    if lookup_error or not isinstance(remote, dict):
        return {
            "lookup_status": "failed",
            "lookup_error": lookup_error or "GitHub pull request lookup failed.",
            "human_approved": None,
            "merged": None,
            "draft": None,
            "github_state": "unknown",
            "pull_request": "lookup_failed",
            "reviewer": None,
            "reviewed_at": None,
            "review_state": None,
        }
    head = remote.get("head") if isinstance(remote.get("head"), dict) else {}
    head_sha = head.get("sha") if isinstance(head.get("sha"), str) else None
    decision = interpret_reviews(reviews, head_sha)
    merged = remote.get("merged") if isinstance(remote.get("merged"), bool) else None
    draft = remote.get("draft") if isinstance(remote.get("draft"), bool) else None
    state = remote.get("state") if isinstance(remote.get("state"), str) and remote.get("state") else "unknown"
    if merged is True:
        pull_state = "merged"
    elif draft is True:
        pull_state = "draft"
    elif state == "open":
        pull_state = "open"
    elif state == "closed":
        pull_state = "closed"
    else:
        pull_state = "unknown"
    return {
        "lookup_status": "ok",
        "lookup_error": "",
        "human_approved": decision["human_approved"],
        "merged": merged,
        "draft": draft,
        "github_state": state,
        "pull_request": pull_state,
        "reviewer": decision["reviewer"],
        "reviewed_at": decision["reviewed_at"],
        "review_state": decision["review_state"],
    }
