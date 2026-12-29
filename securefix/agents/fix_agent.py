"""Agent 2 - Fix Agent: minimal secure change for a confirmed REAL_ISSUE."""

# Allow modern type hints on older Python versions.
from __future__ import annotations

# Compare code lines to build the unified diff.
import difflib

# Field rules for the model's raw output.
from pydantic import Field, model_validator

# Shared "call model + validate + one repair" helper and input helpers.
from securefix.agents.base import call_with_repair, snippet_lines, with_numbered_code
# LLM interface and prompt loader.
from securefix.llm import LLMClient, load_prompt
# Contracts this agent reads and writes.
from securefix.schemas import AlertContext, Contract, FixExplanation, FixProposal, FixRequest, FixStatus
# Normalize earlier diffs before comparing them with a new one.
from securefix.validation.policy import normalize_diff

# Unchanged lines kept around each change.
CONTEXT_LINES = 3


# One replacement the model wants to make in the shown code.
class Edit(Contract):
    path: str  # file to change
    start_line: int | None = Field(default=None, ge=1)  # expected first line of `original`
    original: str = Field(min_length=1)  # exact existing lines
    replacement: str  # new lines (empty string deletes `original`)


# Raw model output, turned into a FixProposal by code.
class _ModelFix(Contract):
    status: FixStatus  # FIX_PROPOSED or CANNOT_FIX
    edits: list[Edit] = Field(default_factory=list)  # replacements for FIX_PROPOSED
    explanation: FixExplanation | None = None  # required for FIX_PROPOSED
    cannot_fix_reason: str | None = None  # required for CANNOT_FIX

    # Check status-specific rules.
    @model_validator(mode="after")
    def _status_fields(self) -> _ModelFix:
        # A proposal needs edits and an explanation.
        if self.status is FixStatus.FIX_PROPOSED and (not self.edits or self.explanation is None):
            # Reject so the agent gets one repair attempt.
            raise ValueError("FIX_PROPOSED requires edits and explanation")
        if self.status is FixStatus.FIX_PROPOSED:
            blank = [k for k, v in self.explanation.model_dump().items() if not v.strip()]
            if blank:
                raise ValueError(f"explanation fields must not be empty: {blank}")
        if self.status is FixStatus.CANNOT_FIX:
            # CANNOT_FIX needs a reason and no edits.
            if not (self.cannot_fix_reason or "").strip():
                raise ValueError("CANNOT_FIX requires cannot_fix_reason")
            if self.edits:
                raise ValueError("CANNOT_FIX must have an empty edits list")
        # Output is valid.
        return self


# Split model-supplied code into lines; one trailing newline is ignored.
def _lines(text: str) -> list[str]:
    # Empty text means no lines.
    return text.removesuffix("\n").split("\n") if text else []


# Turn the model's edits into a canonical unified diff against the shown code.
def build_diff(ctx: AlertContext, edits: list[Edit], allowed: list[str]) -> tuple[list[str], str]:
    # Original lines of every code window.
    windows = [snippet_lines(s) for s in ctx.code_context]
    # Edits per window: (start index, end index, new lines).
    placed: dict[int, list[tuple[int, int, list[str]]]] = {}
    # Locate every edit.
    for edit in edits:
        # Only allowed files may change.
        if edit.path not in allowed:
            # Reject for repair.
            raise ValueError(f"edit path {edit.path} is not in allowed_files {allowed}")
        # Old and new lines of this edit.
        old, new = _lines(edit.original), _lines(edit.replacement)
        # The edit must change something.
        if old == new:
            # Reject for repair.
            raise ValueError(f"edit in {edit.path} does not change anything")
        # Every place the old lines occur in this file's windows.
        hits = [(w, i) for w, s in enumerate(ctx.code_context) if s.path == edit.path
                for i in range(len(windows[w]) - len(old) + 1) if windows[w][i:i + len(old)] == old]
        # Prefer the occurrence at the line the model named.
        exact = [(w, i) for w, i in hits if ctx.code_context[w].start_line + i == edit.start_line]
        # No such code exists.
        if not hits:
            # Reject for repair.
            raise ValueError(f"original lines not found in {edit.path}; copy them exactly without line numbers")
        # Several occurrences and none at the named line.
        if not exact and len(hits) > 1:
            # Reject for repair.
            raise ValueError(f"original lines occur more than once in {edit.path}; give the right start_line")
        # Chosen location.
        w, i = (exact or hits)[0]
        # Remember it.
        placed.setdefault(w, []).append((i, i + len(old), new))

    # Group changed windows by file, keeping file order and line order.
    files = list(dict.fromkeys(ctx.code_context[w].path for w in placed))
    # Diff lines.
    out: list[str] = []
    # One file at a time.
    for path in files:
        # File header.
        out += [f"--- a/{path}", f"+++ b/{path}"]
        # Line shift caused by earlier windows of this file.
        offset = 0
        # Windows in file order.
        for w in sorted((w for w in placed if ctx.code_context[w].path == path),
                        key=lambda w: ctx.code_context[w].start_line):
            # Original and modified window.
            before, after = windows[w], list(windows[w])
            # Last start index seen, to detect overlaps.
            limit = len(before)
            # Apply from the bottom so earlier indexes stay valid.
            for start, end, new in sorted(placed[w], reverse=True):
                # Overlaps the edit applied before.
                if end > limit:
                    # Reject for repair.
                    raise ValueError(f"edits in {path} overlap; merge them into one edit")
                # Replace the lines.
                after[start:end] = new
                # Nothing may reach past this edit now.
                limit = start
            # First line number of this window.
            top = ctx.code_context[w].start_line
            # Compare both versions of the window.
            matcher = difflib.SequenceMatcher(None, before, after, autojunk=False)
            # Changes with surrounding context.
            for group in matcher.get_grouped_opcodes(CONTEXT_LINES):
                # Hunk bounds on both sides.
                i1, i2, j1, j2 = group[0][1], group[-1][2], group[0][3], group[-1][4]
                # Hunk header with absolute line numbers.
                a, b = top + i1 - (i1 == i2), top + offset + j1 - (j1 == j2)
                # Write the header.
                out.append(f"@@ -{a},{i2 - i1} +{b},{j2 - j1} @@")
                # Hunk body.
                for tag, a1, a2, b1, b2 in group:
                    # Unchanged lines.
                    if tag == "equal":
                        # Context.
                        out += [" " + line for line in before[a1:a2]]
                    # Changed lines.
                    else:
                        # Removed, then added.
                        out += ["-" + line for line in before[a1:a2]] + ["+" + line for line in after[b1:b2]]
            # Later windows shift by this window's growth.
            offset += len(after) - len(before)
        # Combined edits cancel each other out.
        if out[-1] == f"+++ b/{path}":
            # Reject for repair.
            raise ValueError(f"edits in {path} cancel each other out")
    # Files changed and the diff text.
    return files, "\n".join(out) + "\n"


# Produces a minimal unified diff (or CANNOT_FIX) for an alert the Review Agent confirmed.
class FixAgent:
    # Set up the agent with an LLM client and a model name.
    def __init__(self, llm: LLMClient, model: str, max_files: int = 3, max_changed_lines: int = 80):
        # Policy limits the model should respect.
        self.limits = {"max_files_changed": max_files, "max_changed_lines": max_changed_lines}
        # LLM used for fixes (real OpenAI or a test fake).
        self.llm = llm
        # Model name, recorded in every proposal.
        self.model = model
        # Load the system prompt and its version from securefix/prompts/fix_agent.md.
        self.system_prompt, self.prompt_version = load_prompt("fix_agent")

    # Produce one FixProposal for the request (never raises for bad model output).
    def run(self, request: FixRequest) -> FixProposal:
        # Alert context and the files the triage allowed.
        ctx, allowed = request.alert_context, request.triage.remediation_guidance.allowed_files
        # Fields decided by code on every output.
        meta = {"alert_number": ctx.alert.number, "attempt": request.attempt,
                "prompt_version": self.prompt_version, "model": self.model}
        # No code for any allowed file means no grounded fix is possible.
        if not any(s.path in allowed and s.content.strip() for s in ctx.code_context):
            # Stop before spending a model call.
            return FixProposal(**meta, status=FixStatus.CANNOT_FIX,
                               cannot_fix_reason="insufficient context: no code for any allowed file")
        # Earlier diffs, which must not be repeated.
        seen = {normalize_diff(p.unified_diff) for p in request.previous_attempts}

        # Turn the raw model JSON into a validated FixProposal.
        def build(data: dict) -> FixProposal:
            # Validate the model's output shape.
            raw = _ModelFix.model_validate(data)
            # The model gave up.
            if raw.status is FixStatus.CANNOT_FIX:
                # Pass the reason on.
                return FixProposal(**meta, status=raw.status, cannot_fix_reason=raw.cannot_fix_reason)
            # Build a diff grounded in the real code.
            files, diff = build_diff(ctx, raw.edits, allowed)
            # Same fix as a rejected attempt.
            if normalize_diff(diff) in seen:
                # Reject for repair.
                raise ValueError("this fix repeats a rejected attempt; propose a different change")
            # Final proposal; deterministic validation decides if it is good.
            return FixProposal(**meta, status=raw.status, files_changed=files, unified_diff=diff,
                               explanation=raw.explanation)

        # Ask the model with the request and numbered code; allows one repair round.
        user = with_numbered_code(request, ctx, policy_limits=self.limits)
        proposal, error = call_with_repair(self.llm, self.system_prompt, user, self.model, build)
        # Still invalid after the repair round.
        if proposal is None:
            # Safe fallback: no code change, the orchestrator marks the alert FAILED.
            return FixProposal(**meta, status=FixStatus.CANNOT_FIX,
                               cannot_fix_reason=f"Fix Agent output failed schema validation twice: {error}")
        # Return the valid proposal.
        return proposal
