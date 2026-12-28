"""Works out what a scan did not check, and says so in the report.

An empty findings list means little unless the reader knows what was looked
at. This module turns skipped files, unfinished rules and failed AI calls into
`ScanCoverage`, and sets each compliance entry's status from it.
"""
import hashlib

from app.core.models import (
    AIStep,
    ComplianceChecklistItem,
    FileAnalysis,
    ScanCoverage,
    UncheckedFile,
)
from app.services import rules_store
from app.services.external_scanners import SCANNERS
from app.services.file_utils import Discovery
from app.services.frameworks import CONTROLS, FRAMEWORKS
from app.services.weaknesses import WEAKNESSES

_MAX_NAMED = 10  # folders and file types in the notes; the report lists them all


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def rules_version() -> str:
    """Changes when a rule is added, removed, edited or turned on or off."""
    return fingerprint("\n".join(sorted(
        f"{r.id}\t{r.pattern}\t{r.language}\t{r.severity.value}" for r in rules_store.get_active_rules())))


def _count(n: int, singular: str) -> str:
    return f"{n:,} {singular}{'' if n == 1 else 's'}"


def _was(n: int) -> str:
    return "was" if n == 1 else "were"


def _step_notes(steps: list[AIStep]) -> list[str]:
    """What the review across files left out."""
    short = [s for s in steps if s.done < s.wanted]
    topics = [s for s in short if s.id.startswith("topic:")]
    notes = []
    if topics:
        parts = [f"{s.name.removeprefix('Related code ')} ({s.done:,} of {s.wanted:,} pieces{f', {s.problem}' if s.problem else ''})" for s in topics]
        notes.append(f"The AI did not compare all related code {', '.join(parts)}.")
    return notes + [f"{s.name}: {s.done:,} of {_count(s.wanted, 'finding')}{f', because {s.problem}' if s.problem else ''}."
                    for s in short if s not in topics]


def _notes(c: ScanCoverage) -> list[str]:
    notes = []
    if c.files_not_scanned:
        n = len(c.files_not_scanned)
        notes.append(f"{_count(n, 'source file')} of {c.files_found:,} {_was(n)} not scanned.")
    shown = c.source_left_out[:_MAX_NAMED]
    notes += [f"{f.path} was not scanned: {f.reason}." for f in shown]
    if more := len(c.source_left_out) - len(shown):
        notes.append(f"Source code in {_count(more, 'other place')} was not scanned.")
    if c.files_partly_scanned:
        n = len(c.files_partly_scanned)
        notes.append(f"{_count(n, 'file')} {_was(n)} only partly scanned because rules timed out.")
    for s in c.scanners:
        if s.status in ("missing", "partial"):
            notes.append(f"{s.name}: {s.detail}.")
        elif s.status == "failed":
            notes.append(f"{s.name} did not finish: {s.detail}.")
    off = c.rules_total - c.rules_enabled
    if off:
        notes.append(f"{_count(off, 'rule')} of {c.rules_total:,} {_was(off)} turned off.")
    if c.findings_suppressed:
        n = c.findings_suppressed
        notes.append(f"{_count(n, 'finding')} {_was(n)} hidden by false-positive marks.")
    if c.ai.requested:
        if c.ai.files_failed:
            n = len(c.ai.files_failed)
            notes.append(f"AI review failed on {_count(n, 'file')}.")
        if c.ai.files_not_reviewed:
            n = len(c.ai.files_not_reviewed)
            notes.append(f"{_count(n, 'file')} had no AI review.")
        notes += _step_notes(c.ai.steps)
        if c.ai.findings_dropped:
            n = c.ai.findings_dropped
            notes.append(f"{_count(n, 'AI finding')} {_was(n)} unusable and left out.")
        if c.ai.architecture_status != "completed":
            why = f": {c.ai.architecture_error}" if c.ai.architecture_error else ""
            notes.append(f"The architecture review did not complete{why}.")
        elif c.ai.architecture_files < c.ai.files_wanted:
            notes.append(f"The architecture review covered {c.ai.architecture_files:,} of {c.ai.files_wanted:,} files.")
    return notes


def _unread(c: ScanCoverage) -> list[UncheckedFile]:
    """The files that a scanner could not parse: once each, with what is wrong when a scanner said so."""
    names: dict[str, list[str]] = {}
    reasons: dict[str, str] = {}
    for s in c.scanners:
        for path in s.unread_files:
            names.setdefault(path, []).append(s.name)
            if path in s.unread_reasons:
                reasons.setdefault(path, s.unread_reasons[path])
    return [
        UncheckedFile(path=path, reason=f"not read by {', '.join(by)}{f' ({reasons[path]})' if path in reasons else ''}")
        for path, by in sorted(names.items())
    ]


def finish_coverage(c: ScanCoverage, file_analyses: list[FileAnalysis], discovery: Discovery | None) -> None:
    """Fill in the totals and notes once scanning and AI review are over."""
    c.files_scanned = sum(fa.analyzed for fa in file_analyses)
    c.files_not_scanned = [
        UncheckedFile(path=fa.file_path, reason=fa.skip_reason or "") for fa in file_analyses if not fa.analyzed
    ]
    if discovery:
        c.files_not_scanned += [UncheckedFile(path=p, reason=r) for p, r in discovery.not_scanned]
        c.source_left_out = [UncheckedFile(path=p, reason=r) for p, r in discovery.source_left_out]
        c.excluded_directories = discovery.excluded_directories
        c.hidden_files = discovery.hidden_files
        c.gitignored_files = discovery.gitignored_files
        c.unsupported_files = discovery.unsupported_files
    c.files_found = c.files_scanned + len(c.files_not_scanned)

    c.rules_total = len(rules_store.get_all_rules())
    active = rules_store.get_active_rules()
    c.rules_enabled = len(active)
    c.rules_run = {r.id: fingerprint(f"{r.pattern}\n{r.language}") for r in active}

    for fa in file_analyses:
        entry = UncheckedFile(path=fa.file_path, reason=fa.skip_reason or "")
        if fa.ai_status == "reviewed":
            c.ai.files_reviewed += 1
        elif fa.ai_status == "failed":
            c.ai.files_failed.append(entry)
        elif fa.ai_status == "not_reviewed":
            c.ai.files_not_reviewed.append(entry)

    c.files_unread = _unread(c)
    c.notes = _notes(c)
    c.complete = not c.notes


def apply_coverage_to_checklists(
    c: ScanCoverage,
    checklists: dict[str, list[ComplianceChecklistItem]],
) -> None:
    """Replace "no_findings" where the scan did not look hard enough to say it."""
    rules = rules_store.get_all_rules()
    # The controls that each external scanner used in this scan can show a problem with.
    covered = {s.id: [ref for w in s.weaknesses for ref in WEAKNESSES[w].refs] for s in SCANNERS}
    files_missed = bool(c.files_not_scanned or c.files_partly_scanned or c.source_left_out)
    for scanner, template in CONTROLS.items():
        for item, spec in zip(checklists[scanner], template, strict=True):
            if item.status == "fail":
                continue
            mapped = [r for r in rules if r.scanner == scanner and spec["ref_substring"] in (r.compliance_ref or "")]
            enabled = [r for r in mapped if r.enabled]
            external = [
                run.status for run in c.scanners
                if run.status != "not_applicable"
                and any(ref.startswith(FRAMEWORKS[scanner].prefix) and spec["ref_substring"] in ref for ref in covered[run.id])
            ]
            scanned = [status for status in external if status in ("completed", "partial")]
            if not (enabled or scanned) or not c.files_scanned:
                item.status = "not_checked"
            elif files_missed or any(status != "completed" for status in external) or len(enabled) < len(mapped):
                item.status = "incomplete"
            else:
                item.status = "no_findings"
