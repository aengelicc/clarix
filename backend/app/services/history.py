"""The history of each finding of a project, across all its scans.

After every scan, the findings of the report are matched with everything that
the project ever had open, not only with the scan before. Each finding keeps
one id, and each thing that happened to it is a row in `finding_events`.
Nothing changes or removes those rows, with one exception: when an older report
is added, or two projects are joined, all scans are gone through again from the
oldest on. What people decided is kept as it was.

For that, `history_scans` keeps what is needed of each report: the findings,
without code, and what the scan covered. It stays when the report is deleted.
"""
import json
import logging
import sqlite3
import uuid
import zlib
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache
from typing import Any, Literal

import regex
from pydantic import BaseModel, Field

from app.core.models import SEVERITY_ORDER, Issue, ProjectReport, SuppressedFinding
from app.services import database, fp_store, projects, rules_store
from app.services.compare import (
    AI_SAYS_GONE,
    AI_TAKES_BACK,
    CONFIRM_FIX,
    SAME_PROBLEM,
    Coverage,
    Matcher,
    findings,
    kind_of,
    load_report,
    path_of,
    similar_ai_finding,
    why_maybe_not_new,
)
from app.services.sarif import all_issues
from app.services.topic_review import OldFinding

log = logging.getLogger(__name__)

State = Literal["open", "unconfirmed", "fixed", "false_positive", "accepted_risk", "not_applicable", "duplicate"]
Decision = Literal["false_positive", "accepted_risk", "not_applicable", "fixed", "reopened", "note"]

NOT_A_PROBLEM = ("false_positive", "not_applicable")
DECIDED = (*NOT_A_PROBLEM, "accepted_risk")


class HistoryError(ValueError):
    """The message is safe to show."""


class DecisionInput(BaseModel):
    decision: Decision
    reason: str = Field(min_length=1, max_length=2000)
    person: str = Field(min_length=1, max_length=200)
    owner: str = Field("", max_length=200)  # who answers for an accepted risk
    until: date | None = None  # the last day that a risk is accepted
    decided_on: date | None = None  # default: today


@dataclass
class Finding:
    id: str
    issue: Issue  # as last reported, without code
    state: str
    first_seen: str
    last_seen: str
    last_scan: int  # the history_scans row that reported it last
    rules: dict[str, str] = field(default_factory=dict)  # fingerprints of its rules in that scan
    scanners: list[str] = field(default_factory=list)  # external rules that ever reported it, such as bandit:B602
    file_sha256: str | None = None
    until: str | None = None
    by_mark: bool = False  # a false-positive mark hides it from scans
    checked_sha256: str | None = None  # of the file when the AI last looked for an AI finding
    same_as: str | None = None  # the id of the finding that stands for this duplicate
    separate: bool = False  # a person said that it is no duplicate

    def state_on(self, day: str) -> str:
        """The state on a day such as 2026-12-28. An accepted risk is open again after its last day."""
        return state_on(self.state, self.until, day)


def state_on(state: str, until: str | None, day: str) -> str:
    return "open" if state == "accepted_risk" and until and until < day else state


@dataclass
class Event:
    finding: Finding
    at: str
    event: str
    scan: int | None = None
    position: int | None = None  # of the finding in the report, see _listed
    severity: str | None = None
    line: int | None = None
    reason: str = ""
    person: str = ""
    owner: str = ""
    until: str | None = None
    decided_on: str | None = None
    by_mark: bool = False


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def time_of(report: ProjectReport) -> str:
    try:
        at = datetime.fromisoformat(report.generated_at)
    except ValueError:
        raise HistoryError("The report does not say when it was made.") from None
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="microseconds")


# --- what is kept of a report ------------------------------------------------------


@lru_cache(maxsize=1)
def _secret_patterns(patterns: tuple[str, ...]) -> list[regex.Pattern]:
    return [regex.compile(p) for p in patterns]


_REMOVED = "[secret removed]"


def redact(text: str) -> str:
    """Take out what looks like a password or key. People and the AI can quote one in a text."""
    for pattern in _secret_patterns(tuple(r.pattern for r in rules_store.get_all_rules() if r.rule_type == "secret")):
        try:
            text = pattern.sub(_REMOVED, text, timeout=1)
        except TimeoutError:
            continue
    return text


def _pare(issue: Issue) -> Issue:
    return issue.model_copy(update={
        "file": path_of(issue), "code_snippet": None, "recommendation": "", "second_look": None,
        "description": redact(issue.description) if issue.source == "llm" else issue.description,
    })


def check_report(report: ProjectReport) -> str:
    """When the report was made. Raises HistoryError when the history cannot use the report."""
    if not report.coverage:
        raise HistoryError("The report was made by a version of Clarix that did not record what it checked.")
    return time_of(report)


def _evidence(report: ProjectReport) -> bytes:
    """The parts of a report that the history needs, without any code."""
    assert report.coverage
    in_files = [fa.model_copy(update={"file_path": fa.file_path.replace("\\", "/"), "summary": "",
                                      "issues": [_pare(i) for i in fa.issues]}) for fa in report.file_analyses]
    listed = sum(len(fa.issues) for fa in in_files) + len(report.project_level_issues)
    kept = ProjectReport(
        repo_name=report.repo_name, overall_risk_score=report.overall_risk_score, source_type=report.source_type, file_analyses=in_files,
        project_level_issues=[_pare(i) for i in report.project_level_issues],
        security_findings=[_pare(i) for i in all_issues(report)[listed:]],  # the ones that are nowhere else
        coverage=report.coverage.model_copy(update={
            "suppressed": [s.model_copy(update={"issue": _pare(s.issue), "reason": redact(s.reason)}) for s in report.coverage.suppressed],
            "ai": report.coverage.ai.model_copy(update={"old_findings": [
                o.model_copy(update={"description": redact(o.description), "reason": redact(o.reason), "same_as": redact(o.same_as)})
                for o in report.coverage.ai.old_findings]})}),
        metadata=report.metadata, generated_at=report.generated_at,
    )
    return zlib.compress(kept.model_dump_json().encode())


def read_evidence(data: bytes) -> ProjectReport:
    return load_report(zlib.decompress(data).decode())


class _Scan:
    """One scan, as kept."""

    def __init__(self, id_: int, at: str, evidence: bytes):
        self.id, self.at = id_, at
        self.report = read_evidence(evidence)
        self.coverage = Coverage(self.report)
        assert self.report.coverage
        self.rules_run = self.report.coverage.rules_run
        self.reported = findings(self.report)
        self.hidden = self.report.coverage.suppressed
        self.sha256 = {path: fa.sha256 for path, fa in self.coverage.files.items()}


# --- matching --------------------------------------------------------------------------


def _same_text(a: Issue, b: Issue) -> bool:
    return a.line_hash == b.line_hash if a.line_hash or b.line_hash else a.description == b.description


def _identity(issue: Issue) -> tuple:
    return (path_of(issue), kind_of(issue), issue.line_hash or issue.description)


class Ledger:
    """The findings of one project. `events` collects what happens to them."""

    def __init__(self, known: Iterable[Finding], load: Callable[[int], _Scan]):
        self.findings = list(known)
        self.events: list[Event] = []
        self._load = load

    def _pair(self, known: Iterable[Finding], issues: list[Issue], *steps: tuple) -> tuple[list[tuple[Finding, Issue]], list[Issue]]:
        """Match findings with issues, one to one. Returns the pairs and the issues that are left."""
        by_issue = {id(f.issue): f for f in known}
        m = Matcher([f.issue for f in by_issue.values()], issues)
        for step in steps:
            m.pair(*step)
        return [(by_issue[id(a)], b) for a, b in m.pairs], m.later

    def _pair_moved(self, known: list[Finding], issues: list[Issue], scan: _Scan) -> tuple[list[tuple[Finding, Issue]], list[Issue]]:
        """Match findings whose file is gone with the same text in a file that came later."""
        groups: dict[int, list[Finding]] = defaultdict(list)
        for f in known:
            if f.issue.line_hash and path_of(f.issue) not in scan.coverage.files:
                groups[f.last_scan].append(f)
        pairs = []
        for last_scan, group in groups.items():
            before = self._load(last_scan).coverage.files
            added = [i for i in issues if i.line_hash and path_of(i) not in before]
            found, _ = self._pair(group, added, (lambda i: (kind_of(i), i.line_hash),))
            pairs += found
            used = {id(i) for _, i in found}
            issues = [i for i in issues if id(i) not in used]
        return pairs, issues

    def observe(self, scan: _Scan, previous: _Scan | None) -> None:
        """Go through one report, which must be the newest so far."""
        hidden = {id(s.issue): s for s in scan.hidden}
        positions = {id(i): n for n, i in enumerate([*scan.reported, *(s.issue for s in scan.hidden)])}
        left = [*scan.reported, *(s.issue for s in scan.hidden)]
        alive = [f for f in self.findings if f.state != "fixed"]
        pairs: list[tuple[Finding, Issue]] = []

        def take(result: tuple[list[tuple[Finding, Issue]], list[Issue]]) -> None:
            nonlocal left, alive
            pairs.extend(result[0])
            left = result[1]
            matched = {f.id for f, _ in result[0]}
            alive = [f for f in alive if f.id not in matched]

        # The same text, wherever it moved in the file.
        take(self._pair(alive, left, (_identity,)))
        # Text that changed but is still reported. A decision was about the old text, so those come last,
        # and a false positive stays what it was.
        marked, left = [i for i in left if id(i) in hidden], [i for i in left if id(i) not in hidden]
        reworded = (lambda i: (path_of(i), kind_of(i)) if i.source == "llm" else None, similar_ai_finding)
        edited = (lambda i: (path_of(i), kind_of(i)) if i.source != "llm" else None,)
        for states in (("open", "unconfirmed"), ("accepted_risk", "not_applicable")):
            take(self._pair([f for f in alive if f.state in states], left, reworded, edited))
        take(self._pair_moved(alive, left, scan))
        # A mark for the whole file also covers text that changed. That is a decision and not a fix.
        rest, left = left, marked
        take(self._pair([f for f in alive if f.state in ("open", "unconfirmed")], left, reworded, edited))
        left, marked = rest, left
        # Something that was fixed is only the same problem again when its text is the same too.
        fixed = [f for f in self.findings if f.state == "fixed"]
        returned, left = self._pair(fixed, [*left, *marked], (_identity,))
        pairs += returned
        matched = {f.id for f, _ in returned}
        moved, left = self._pair_moved([f for f in fixed if f.id not in matched], left, scan)
        pairs += moved

        # When the words of a duplicate are reported and not those of the finding that stands for it, that one was seen.
        paired = {f.id for f, _ in pairs}
        for n, (finding, issue) in enumerate(pairs):
            if finding.state == "duplicate" and id(issue) not in hidden and (kept := self._stands_for(finding)) and kept.id not in paired:
                pairs[n] = (kept, issue)
                paired.add(kept.id)
                alive = [f for f in alive if f.id != kept.id]

        for finding, issue in pairs:
            self._seen(finding, issue, scan, hidden.get(id(issue)), positions[id(issue)])
        news = {path_of(i) for i in left if i.source == "llm"}
        doubles = []
        for finding in alive:
            if finding.state in ("open", "unconfirmed") and not finding.separate and (same := scan.coverage.same_problem(finding.issue)):
                doubles.append((finding, same))
            else:
                self._missing(finding, scan, path_of(finding.issue) in news)
        for issue in left:
            reason = why_maybe_not_new(issue, previous.report, previous.coverage, scan.rules_run) if previous else ""
            finding = Finding(id=str(uuid.uuid4()), issue=issue, state="open", first_seen=scan.at, last_seen=scan.at,
                              last_scan=scan.id)
            self.findings.append(finding)
            self._report(finding, issue, scan)
            self._add(finding, scan, "opened", position=positions[id(issue)], reason=reason)
            if id(issue) in hidden:
                self._hide(finding, scan, hidden[id(issue)])
        reported = {(path_of(f.issue), f.issue.description): f for f in self.findings
                    if doubles and f.last_scan == scan.id and f.issue.source == "llm" and f.state == "open"}
        for finding, same in doubles:
            if kept := reported.get((path_of(finding.issue), same)):
                self._merge(finding, kept, scan)
            else:
                finding.state, finding.checked_sha256 = "unconfirmed", scan.sha256.get(path_of(finding.issue))
                self._add(finding, scan, "unconfirmed", reason=f"The AI says that this is the same problem as one that was set aside: {same}")

    def _stands_for(self, finding: Finding) -> Finding | None:
        by_id = {f.id: f for f in self.findings}
        seen: set[str] = set()
        while finding.state == "duplicate" and finding.same_as in by_id and finding.id not in seen:
            seen.add(finding.id)
            finding = by_id[finding.same_as]
        return None if finding.state == "duplicate" else finding

    def _merge(self, finding: Finding, kept: Finding, scan: _Scan) -> None:
        """Nothing is fixed by this: the problem stays open, as one finding, since the first time that it was seen."""
        finding.state, finding.same_as = "duplicate", kept.id
        finding.checked_sha256 = scan.sha256.get(path_of(finding.issue))
        self._add(finding, scan, "duplicate", reason=f"{SAME_PROBLEM}: {kept.issue.description}")
        if finding.first_seen < kept.first_seen:
            kept.first_seen = finding.first_seen

    def _add(self, finding: Finding, scan: _Scan, event: str, **details: Any) -> None:
        issue = finding.issue
        self.events.append(Event(finding, scan.at, event, scan.id, severity=issue.severity.value, line=issue.line, **details))

    def _report(self, finding: Finding, issue: Issue, scan: _Scan) -> None:
        finding.issue, finding.last_seen, finding.last_scan = issue, scan.at, scan.id
        finding.rules = {r: scan.rules_run[r] for r in [issue.rule_id or "", *issue.also_found_by] if r in scan.rules_run}
        external = [r for r in [issue.rule_id or "", *issue.also_found_by] if ":" in r]
        finding.scanners = list(dict.fromkeys([*finding.scanners, *external]))
        finding.file_sha256 = finding.checked_sha256 = scan.sha256.get(path_of(issue))

    def _hide(self, finding: Finding, scan: _Scan, mark: SuppressedFinding) -> None:
        finding.state, finding.by_mark, finding.until = "false_positive", True, None
        self._add(finding, scan, "false_positive", reason=mark.reason, person=mark.marked_by,
                  decided_on=mark.marked_at[:10] or None, by_mark=True)

    def _seen(self, finding: Finding, issue: Issue, scan: _Scan, mark: SuppressedFinding | None, position: int) -> None:
        before = finding.issue
        file_unchanged = finding.file_sha256 is not None and finding.file_sha256 == scan.sha256.get(path_of(issue))
        same = path_of(before) == path_of(issue) and (_same_text(before, issue) or issue.source == "llm" and file_unchanged)
        moved = f"Moved from {path_of(before)}." if path_of(before) != path_of(issue) else ""
        why = ""
        if not mark:
            if finding.state == "fixed":
                why = "It was reported again."
            elif finding.state == "false_positive" and finding.by_mark:
                why = "No false-positive mark covers it any more."
            elif finding.state in DECIDED and not same:
                why = "The code changed after the decision."
            elif finding.state_on(scan.at[:10]) != finding.state:
                why = f"The risk was accepted until {finding.until}."
        self._report(finding, issue, scan)
        if mark and finding.state != "false_positive":
            self._add(finding, scan, "seen", position=position, reason=moved)
            self._hide(finding, scan, mark)
        elif why:
            finding.state, finding.by_mark, finding.until = "open", False, None
            self._add(finding, scan, "reopened", position=position, reason=" ".join(x for x in (why, moved) if x))
        else:
            finding.by_mark = finding.by_mark or mark is not None
            if finding.state == "unconfirmed":
                finding.state = "open"
            self._add(finding, scan, "seen", position=position, reason=moved)

    def _missing(self, finding: Finding, scan: _Scan, news: bool) -> None:
        """`news` is whether the AI reported something in its file that was not known. That can be the same problem."""
        if finding.state in NOT_A_PROBLEM or finding.state == "duplicate":
            return  # there was nothing to fix
        issue = finding.issue
        path, sha256 = path_of(issue), finding.file_sha256
        prefix = ""
        # A scanner that did not run last time either still has to look before this counts as fixed.
        by = [r for r in dict.fromkeys([issue.rule_id or "", *issue.also_found_by, *finding.scanners]) if r]
        if sha256 and path not in scan.coverage.files:
            before = self._load(finding.last_scan).coverage.files
            new_path = next((p for p, s in scan.sha256.items() if s == sha256 and p not in before), None)
            if new_path:
                prefix = f"The file moved from {path} to {new_path}. "
                issue = issue.model_copy(update={"file": new_path})
        unchanged = issue.source == "llm" and sha256 is not None and scan.sha256.get(path_of(issue)) == sha256
        checked = None
        if answer := scan.coverage.ai_answer(finding.issue):
            reason: str | None = answer.replace(AI_SAYS_GONE, AI_TAKES_BACK).replace(CONFIRM_FIX, "") if unchanged else answer
            checked = scan.sha256.get(path_of(issue))
        elif unchanged and not prefix and (not news or finding.separate):
            return  # nothing happened to it, so it stays what it was
        elif unchanged:
            reason = "The AI did not report this again, but the file has not changed."
        else:
            reason = scan.coverage.why_not_checked(issue.model_copy(update={"also_found_by": by[1:]}), finding.rules)
        if reason:
            if finding.state != "accepted_risk":
                finding.issue, finding.state, finding.checked_sha256 = issue, "unconfirmed", checked
                self._add(finding, scan, "unconfirmed", reason=prefix + reason)
            return
        if not prefix and scan.report.coverage and scan.report.coverage.earlier_files.get(path) == "gone":
            proof = "The file was deleted."
        else:
            proof = f"{prefix}Checked again with {', '.join(by)}, without a finding."
        if issue.weakness == "secret":
            proof += " The secret may still be in the git history, so check that it was revoked."
        finding.state, finding.until = "fixed", None
        self._add(finding, scan, "fixed", reason=proof)

    def decide(self, finding: Finding, event: Event) -> None:
        """Apply what a person decided."""
        if event.event != "note":
            finding.separate = finding.separate or finding.state == "duplicate" and event.event == "reopened"
            finding.until, finding.by_mark, finding.same_as = event.until, event.by_mark, None
            finding.state = "open" if event.event == "reopened" else event.event
        event.finding = finding
        self.events.append(event)


# --- the database ----------------------------------------------------------------------------


def _loader(db: sqlite3.Connection) -> Callable[[int], _Scan]:
    @lru_cache(maxsize=8)
    def load(id_: int) -> _Scan:
        row = db.execute("SELECT id, at, evidence FROM history_scans WHERE id = ?", (id_,)).fetchone()
        return _Scan(row["id"], row["at"], row["evidence"])
    return load


def findings_in(db: sqlite3.Connection, project_id: str) -> list[Finding]:
    rows = db.execute("SELECT * FROM findings WHERE project_id = ? ORDER BY rowid", (project_id,)).fetchall()
    result = []
    for row in rows:
        details = json.loads(row["details"])
        result.append(Finding(id=row["id"], state=row["state"], first_seen=row["first_seen"], last_seen=row["last_seen"],
                              **{**details, "issue": Issue(**details["issue"])}))
    return result


def _write(db: sqlite3.Connection, project_id: str, changed: Iterable[Finding], events: Iterable[Event]) -> None:
    db.executemany(
        "INSERT INTO findings (id, project_id, file, kind, line_hash, description, severity, state, first_seen, last_seen, details) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET file = excluded.file, kind = excluded.kind, "
        "line_hash = excluded.line_hash, description = excluded.description, severity = excluded.severity, "
        "state = excluded.state, first_seen = excluded.first_seen, last_seen = excluded.last_seen, details = excluded.details",
        [(f.id, project_id, path_of(f.issue), "/".join(str(k) for k in kind_of(f.issue)), f.issue.line_hash,
          f.issue.description, f.issue.severity.value, f.state, f.first_seen, f.last_seen,
          json.dumps({"issue": f.issue.model_dump(mode="json", exclude_defaults=True), "last_scan": f.last_scan, "rules": f.rules,
                      "scanners": f.scanners, "file_sha256": f.file_sha256, "until": f.until, "by_mark": f.by_mark,
                      "checked_sha256": f.checked_sha256, "same_as": f.same_as, "separate": f.separate}))
         for f in changed])
    db.executemany(
        "INSERT INTO finding_events (finding_id, history_scan_id, position, at, event, severity, line, reason, person, owner, "
        "until, decided_on, by_mark) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(e.finding.id, e.scan, e.position, e.at, e.event, e.severity, e.line, e.reason, e.person, e.owner, e.until,
          e.decided_on, e.by_mark) for e in events])


def record(db: sqlite3.Connection, project_id: str, scan_id: str, report: ProjectReport, label: str | None = None) -> bool:
    """Add a report to the history of its project. False when it was in there already.

    Call it in the transaction that saves the report. Raises HistoryError when the report cannot be used.
    """
    at, evidence = check_report(report), _evidence(report)
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    if db.execute("SELECT 1 FROM history_scans WHERE project_id = ? AND at = ?", (project_id, at)).fetchone():
        return False
    last = db.execute("SELECT id, at FROM history_scans WHERE project_id = ? ORDER BY at DESC LIMIT 1", (project_id,)).fetchone()
    row_id = db.execute(
        "INSERT INTO history_scans (project_id, scan_id, at, commit_sha, branch, uncommitted, label, evidence) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (project_id, scan_id, at, report.metadata.get("commit"), report.metadata.get("branch"),
         bool(report.metadata.get("uncommitted_changes")), label or None, evidence)).lastrowid
    assert row_id is not None
    if last and last["at"] > at:
        _rebuild(db, project_id)
        return True
    load = _loader(db)
    ledger = Ledger(findings_in(db, project_id), load)
    ledger.observe(load(row_id), load(last["id"]) if last else None)
    changed = {e.finding.id: e.finding for e in ledger.events}
    # One that a duplicate went into was reported too, so it is among these with its new first date.
    _write(db, project_id, changed.values(), ledger.events)
    return True


def _rebuild(db: sqlite3.Connection, project_id: str) -> None:
    """Go through all scans and decisions of a project again, oldest first. Findings keep their ids."""
    old = db.execute("SELECT e.* FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.project_id = ? "
                     "ORDER BY e.id", (project_id,)).fetchall()
    old_id = {(e["history_scan_id"], e["position"]): e["finding_id"] for e in old if e["position"] is not None}
    places: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for place, finding_id in old_id.items():
        places[finding_id].append(place)
    decisions = sorted((e for e in old if e["history_scan_id"] is None), key=lambda e: e["at"])

    load = _loader(db)
    ledger = Ledger([], load)
    at_place: dict[tuple[int | None, int | None], Finding] = {}

    def decide_until(at: str | None) -> None:
        nonlocal decisions
        waiting = []
        for e in decisions:
            finding = next((at_place[p] for p in reversed(places[e["finding_id"]]) if p in at_place), None)
            if (at is None or e["at"] <= at) and finding:
                ledger.decide(finding, Event(finding, **{k: e[k] for k in (
                    "at", "event", "severity", "line", "reason", "person", "owner", "until", "decided_on")},
                    by_mark=bool(e["by_mark"])))
            else:
                waiting.append(e)
        decisions = waiting

    previous = None
    for row in db.execute("SELECT id, at FROM history_scans WHERE project_id = ? ORDER BY at", (project_id,)).fetchall():
        decide_until(row["at"])
        scan = load(row["id"])
        done = len(ledger.events)
        ledger.observe(scan, previous)
        at_place |= {(e.scan, e.position): e.finding for e in ledger.events[done:] if e.position is not None}
        previous = scan
    decide_until(None)
    if decisions:
        raise RuntimeError("A decision lost its finding")  # the caller's transaction is undone

    # The finding keeps the id it was first known by. Two that turn out to be one keep the first.
    used: set[str] = set()
    kept_for = [(f, next(k for k in ledger.findings if k.id == f.same_as)) for f in ledger.findings if f.same_as]
    places_of: dict[str, list[tuple[int | None, int | None]]] = defaultdict(list)
    for place, finding in at_place.items():
        places_of[finding.id].append(place)
    for finding in ledger.findings:
        known = [old_id[p] for p in places_of[finding.id] if p in old_id and old_id[p] not in used]
        if known:
            finding.id = known[0]
            used.add(known[0])
    for finding, kept in kept_for:
        finding.same_as = kept.id
    db.execute("DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE project_id = ?)", (project_id,))
    db.execute("DELETE FROM findings WHERE project_id = ?", (project_id,))
    _write(db, project_id, ledger.findings, ledger.events)


def catch_up(project_id: str | None = None) -> None:
    """Add stored reports that are not in the history yet, oldest first, such as those from an older version."""
    with database.connect() as db:
        waiting = [row["id"] for row in db.execute(
            "SELECT id FROM scans WHERE report IS NOT NULL AND history_status IS NULL AND project_id IS NOT NULL "
            "AND (? IS NULL OR project_id = ?) ORDER BY json_extract(report, '$.generated_at')", (project_id, project_id))]
    for scan_id in waiting:
        with database.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT report, project_id, request FROM scans WHERE id = ? AND history_status IS NULL "
                             "AND report IS NOT NULL", (scan_id,)).fetchone()
            if row:
                status = add_stored(db, row["project_id"], scan_id, row["report"], json.loads(row["request"]).get("label"))
                db.execute("UPDATE scans SET history_status = ? WHERE id = ?", (status, scan_id))


def add_stored(db: sqlite3.Connection, project_id: str, scan_id: str, report: str, label: str | None) -> str:
    """Add a report from the database. Returns "recorded", or why it cannot be in the history."""
    try:
        record(db, project_id, scan_id, load_report(report), label)
    except HistoryError as e:
        return str(e)
    except ValueError:
        return "The report cannot be read."
    return "recorded"


def files_to_follow(project_id: str) -> set[str]:
    """Files that ever had a finding. A scan says what became of them.

    Also those where all is fixed: a comparison with an older scan has to know that a file was deleted in between.
    """
    with database.connect() as db:
        rows = db.execute("SELECT DISTINCT file FROM findings WHERE project_id = ?", (project_id,)).fetchall()
    return {row["file"] for row in rows}


def open_ai_findings(project_id: str) -> list[OldFinding]:
    """AI findings that a new scan should ask about, because the AI words them differently each time."""
    # One that is not confirmed and has no `checked_sha256` was never asked about.
    return [OldFinding(f.issue, f.checked_sha256 or (None if f.state == "unconfirmed" else f.file_sha256),
                       settled=f.state in (*NOT_A_PROBLEM, "duplicate"))
            for f in read_findings(project_id) if f.issue.source == "llm" and f.state != "fixed"]


def set_label(project_id: str, history_scan_id: int, label: str) -> bool:
    text = label.strip() or None
    with database.connect() as db:
        row = db.execute("UPDATE history_scans SET label = ? WHERE id = ? AND project_id = ? RETURNING scan_id",
                         (text, history_scan_id, project_id)).fetchone()
        if row:
            db.execute("UPDATE scans SET request = json_set(request, '$.label', ?) WHERE id = ?", (text, row["scan_id"]))
    return row is not None


# --- what people decide ------------------------------------------------------------------------


def read_findings(project_id: str) -> list[Finding]:
    with database.connect() as db:
        return findings_in(db, project_id)


def _can_mark(issue: Issue) -> bool:
    """Whether a mark can recognise this one finding in the next scan."""
    return _REMOVED not in issue.description if issue.rule_id is None else bool(issue.line_hash)


def _covering_mark(finding: Finding, keys: Sequence[str]) -> dict[str, Any] | None:
    i = finding.issue
    if i.rule_id is None:
        return fp_store.find_mark(path_of(i), description_hash=fp_store.hash_description(i.description), project=keys)
    return fp_store.find_mark(path_of(i), i.rule_id, project=keys, line_hash=i.line_hash, merged_rules=i.also_found_by)


def check_decision(finding: Finding, d: DecisionInput) -> None:
    """Raise HistoryError when this cannot be decided about the finding."""
    today = datetime.now(UTC).date()
    if not d.reason.strip() or not d.person.strip():
        raise HistoryError("Say who decided and why.")
    if d.decided_on and d.decided_on > today:
        raise HistoryError("The date of the decision is in the future.")
    if d.decision == "accepted_risk":
        if not d.owner.strip() or not d.until:
            raise HistoryError("An accepted risk needs an owner and an end date.")
        if d.until < today:
            raise HistoryError("The end date of the accepted risk is in the past.")
    if d.decision == "fixed" and finding.state not in ("unconfirmed", "duplicate"):
        raise HistoryError("It is fixed already." if finding.state == "fixed" else
                           "The last scan that looked for it still found it. Scan again to show that it is fixed."
                           if finding.state == "open" else "Reopen it first.")
    if d.decision in DECIDED and finding.state == "fixed":
        raise HistoryError("It is fixed, so there is nothing to decide.")
    if finding.state == "duplicate" and d.decision not in ("reopened", "note"):
        raise HistoryError("It counts as the same problem as another finding. Decide about that one, or take this back first.")
    if d.decision == "reopened" and finding.state not in (*DECIDED, "duplicate"):
        raise HistoryError("There is no decision to take back.")


def decide(project_id: str, finding_id: str, d: DecisionInput) -> None:
    """Record a decision. A false positive is also left out of later scans, when its line can be recognised."""
    keys = projects.keys(project_id)
    finding = next((f for f in read_findings(project_id) if f.id == finding_id), None)
    if not finding:
        raise HistoryError("This finding is not in the project.")
    check_decision(finding, d)
    issue, by_mark = finding.issue, False
    reason, person, owner = redact(d.reason.strip()), d.person.strip(), d.owner.strip()
    mark = _covering_mark(finding, keys)
    if mark and finding.state == "false_positive" and d.decision not in ("note", "false_positive"):
        if not mark.get("scope") or mark["scope"] == "file":
            raise HistoryError("A mark for the whole file covers this. Remove it under Changes and audit first.")
        fp_store.remove_mark(mark["id"])
    if d.decision == "false_positive" and (mark or _can_mark(issue)):
        by_mark = True
        if not mark:
            fp_store.add_mark(
                path_of(issue), reason=reason, rule_id=issue.rule_id, marked_by=person, project=keys, line=issue.line,
                description=issue.description, line_hash=issue.line_hash if issue.rule_id else None,
                description_hash=None if issue.rule_id else fp_store.hash_description(issue.description))
    with database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        # Read again: a scan can have finished in the meantime.
        finding = next((f for f in findings_in(db, project_id) if f.id == finding_id), None)
        if not finding:
            raise HistoryError("This finding is not in the project.")
        ledger = Ledger([finding], _loader(db))
        ledger.decide(finding, Event(
            finding, now(), d.decision, severity=issue.severity.value, line=issue.line, reason=reason, person=person,
            owner=owner if d.decision == "accepted_risk" else "",
            until=d.until.isoformat() if d.until and d.decision == "accepted_risk" else None,
            decided_on=(d.decided_on or datetime.now(UTC).date()).isoformat(), by_mark=by_mark))
        _write(db, project_id, [finding], ledger.events)


def decide_together(project_id: str, finding_ids: Sequence[str], d: DecisionInput) -> int:
    """Record one decision of a person about several findings that are not confirmed as fixed. All of them or none.

    Not for false positives, because each of those needs its own mark.
    """
    if d.decision not in ("fixed", "not_applicable"):
        raise HistoryError("Only a fix, or that findings do not apply, can be recorded for several findings at once.")
    reason, person = redact(d.reason.strip()), d.person.strip()
    with database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        by_id = {f.id: f for f in findings_in(db, project_id)}
        chosen = [by_id[i] for i in dict.fromkeys(finding_ids) if i in by_id]
        if len(chosen) != len(set(finding_ids)) or any(f.state != "unconfirmed" for f in chosen):
            raise HistoryError("Some of these findings changed in the meantime. Nothing was saved. Load the history again.")
        ledger = Ledger(chosen, _loader(db))
        for f in chosen:
            check_decision(f, d)
            ledger.decide(f, Event(f, now(), d.decision, severity=f.issue.severity.value, line=f.issue.line, reason=reason, person=person,
                                   decided_on=(d.decided_on or datetime.now(UTC).date()).isoformat()))
        _write(db, project_id, chosen, ledger.events)
    return len(chosen)


def sync_marks() -> None:
    """Record false-positive marks that were added or removed since the last scan."""
    with database.connect() as db:
        ids = [row["id"] for row in db.execute("SELECT id FROM projects").fetchall()]
    for project_id in ids:
        keys = projects.keys(project_id)
        with database.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            ledger = Ledger([], _loader(db))
            for f in findings_in(db, project_id):
                if f.state in ("fixed", "duplicate"):
                    continue
                mark = _covering_mark(f, keys)
                if mark and f.state != "false_positive":
                    ledger.decide(f, Event(f, now(), "false_positive", severity=f.issue.severity.value, line=f.issue.line,
                                           reason=redact(mark.get("reason") or ""), person=mark.get("marked_by") or "",
                                           decided_on=(mark.get("marked_at") or "")[:10] or None, by_mark=True))
                elif not mark and f.state == "false_positive" and f.by_mark and _REMOVED not in f.issue.description:
                    ledger.decide(f, Event(f, now(), "reopened", severity=f.issue.severity.value, line=f.issue.line,
                                           reason="The false-positive mark was removed."))
            _write(db, project_id, [e.finding for e in ledger.events], ledger.events)


# --- whole projects ---------------------------------------------------------------------------------


def join(project_id: str, other_id: str) -> None:
    """Move everything of another project into this one. This cannot be undone."""
    if project_id == other_id:
        raise HistoryError("Choose two different projects.")
    catch_up(project_id)
    catch_up(other_id)
    with database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT count(*) FROM projects WHERE id IN (?, ?)", (project_id, other_id)).fetchone()[0] != 2:
            raise HistoryError("Project not found.")
        for row in db.execute("SELECT id, at FROM history_scans WHERE project_id = ?", (other_id,)).fetchall():
            at = row["at"]
            # The same report can be in both. Two scans of one project cannot have the same time.
            while db.execute("SELECT 1 FROM history_scans WHERE project_id = ? AND at = ?", (project_id, at)).fetchone():
                at = (datetime.fromisoformat(at) + timedelta(microseconds=1)).isoformat(timespec="microseconds")
            db.execute("UPDATE history_scans SET project_id = ?, at = ? WHERE id = ?", (project_id, at, row["id"]))
        for table in ("scans", "findings", "project_keys"):
            db.execute(f"UPDATE {table} SET project_id = ? WHERE project_id = ?", (project_id, other_id))
        # Marks for a project without an address are kept under its id.
        db.execute("INSERT OR IGNORE INTO project_keys (key, project_id) VALUES (?, ?)", (f"project:{other_id}", project_id))
        db.execute("DELETE FROM projects WHERE id = ?", (other_id,))
        _rebuild(db, project_id)
    log.info("Project %s joined into %s", other_id, project_id)


def by_severity(severities: Iterable[str]) -> dict[str, int]:
    """How many of each, worst first, with every severity named."""
    counts = dict.fromkeys(reversed(SEVERITY_ORDER), 0)
    for severity in severities:
        counts[severity] += 1
    return counts
