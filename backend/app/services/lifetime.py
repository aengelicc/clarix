"""What became of every finding of a project, for all time or for a period.

Everything here is worked out from the events in `history`, so the same events
always give the same numbers. Counts are about the application: findings in
tests and documentation, and those about speed and structure, are left out and
only counted, like in the audit report.
"""
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Literal

from pydantic import BaseModel, Field

from app.core.models import SEVERITY_ORDER, Issue, ScanCoverage
from app.services import database, history
from app.services.ai_review import describe_models
from app.services.compare import AI_SAYS_GONE, AI_TAKES_BACK, ComparedFinding, path_of
from app.services.history import DECIDED, Finding, HistoryError, by_severity, state_on
from app.services.topic_review import QUALITY

_OLDEST = 20


class Happened(BaseModel):
    at: str
    event: str
    commit: str | None = None
    label: str | None = None
    reason: str = ""
    person: str = ""
    owner: str = ""
    until: str | None = None
    decided_on: str | None = None


class LifetimeFinding(BaseModel):
    id: str
    state: str  # at the end of the period; an accepted risk that has run out is open
    severity: str
    file: str
    line: int | None = None
    rule: str  # empty for an AI finding
    also_found_by: list[str] = Field(default_factory=list)
    description: str
    cwe: str | None = None
    area: str
    first_seen: str
    first_commit: str | None = None
    last_seen: str
    fixed_at: str | None = None
    fixed_commit: str | None = None
    days_open: int  # since it was first seen, or came back
    times_reopened: int = 0
    note: str = ""  # the latest note, or why it is not confirmed
    decision: Happened | None = None  # the one that counts now
    ai_says_gone: bool = False  # not confirmed, and the AI looked for this exact problem again
    ai_takes_back: bool = False  # the same, but the code did not change, so it was not fixed
    expired: bool = False  # it was an accepted risk, and the date has passed
    events: list[Happened] = Field(default_factory=list)  # without scans that only saw it again


class Remediation(BaseModel):
    finding_id: str
    severity: str
    file: str
    line: int | None = None
    description: str
    first_seen: str
    first_commit: str | None = None
    opened_at: str  # the first time, or when it came back
    fixed_at: str
    fixed_commit: str | None = None
    days_open: int
    proof: str
    note: str = ""
    came_back: str | None = None


class ScannerVersion(BaseModel):
    name: str
    version: str
    status: str


class ScanInHistory(BaseModel):
    id: int
    scan_id: str
    has_report: bool
    at: str
    label: str | None = None
    commit: str | None = None
    branch: str | None = None
    uncommitted: bool = False
    open: dict[str, int]  # by severity, right after this scan
    opened: int = 0
    fixed: int = 0
    reopened: int = 0
    unconfirmed: int = 0
    checked_less: list[str] = Field(default_factory=list)  # than another scan in this report
    files_scanned: int = 0
    files_found: int = 0
    ai_files: int = 0
    ai_model: str | None = None
    scanners: list[ScannerVersion] = Field(default_factory=list)
    rules_enabled: int = 0
    rules_total: int = 0
    rules_version: str | None = None
    clarix_version: str | None = None
    frameworks: list[str] = Field(default_factory=list)  # names with their editions
    notes: list[str] = Field(default_factory=list)


class Summary(BaseModel):
    open: int = 0
    open_by_severity: dict[str, int]
    unconfirmed: int = 0  # part of open
    unconfirmed_ai: int = 0  # part of unconfirmed
    found: int = 0  # without duplicates
    duplicate: int = 0  # the same problem as another finding, so counted there
    fixed: int = 0  # and still fixed
    reopened: int = 0
    accepted_risk: int = 0
    false_positive: int = 0
    not_applicable: int = 0
    open_elsewhere: int = 0  # in tests and documentation
    open_quality: int = 0  # speed and structure


class DaysToFix(BaseModel):
    severity: str
    fixes: int
    median_days: float


class Lifetime(BaseModel):
    project_id: str
    project: str
    generated_at: str
    start: str | None = None
    end: str | None = None
    period: str
    summary: Summary
    scans: list[ScanInHistory] = Field(default_factory=list)
    remediations: list[Remediation] = Field(default_factory=list)
    days_to_fix: list[DaysToFix] = Field(default_factory=list)
    reopened: list[LifetimeFinding] = Field(default_factory=list)
    oldest_open: list[LifetimeFinding] = Field(default_factory=list)
    decided: list[LifetimeFinding] = Field(default_factory=list)  # also in tests and documentation
    findings: list[LifetimeFinding] = Field(default_factory=list)
    not_included: list[str] = Field(default_factory=list)  # stored reports that could not be used


def _days(start: str, end: str) -> int:
    return max(0, (datetime.fromisoformat(end) - datetime.fromisoformat(start)).days)


def _counts(issue: Issue) -> Literal["app", "elsewhere", "quality"]:
    if issue.category in QUALITY:
        return "quality"
    return "app" if issue.area == "app" else "elsewhere"


def _limit(value: str | None, scans: list, last: bool) -> tuple[str | None, str]:
    """The moment that a period starts after or ends at, and its name. Takes a date or the label of a scan."""
    value = (value or "").strip()
    if not value:
        return None, ""
    labelled = [s for s in scans if (s["label"] or "").lower() == value.lower()]
    if labelled:
        # What the first scan with this label found was there before, so the period starts right after it.
        return (labelled[-1] if last else labelled[0])["at"], value
    try:
        day = date.fromisoformat(value)
    except ValueError:
        raise HistoryError(f"'{value}' is not a date such as 2026-12-28, and no scan has it as its label.") from None
    midnight = datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1 if last else 0) - timedelta(microseconds=1)
    return midnight.isoformat(timespec="microseconds"), day.isoformat()


class _Track:
    """One finding while its events are replayed."""

    def __init__(self, finding: Finding):
        self.finding = finding
        self.counted = _counts(finding.issue)
        self.state = ""
        self.severity = finding.issue.severity.value
        self.line = finding.issue.line
        self.until: str | None = None
        self.opened_at = finding.first_seen
        self.first_commit: str | None = None
        self.last_seen = finding.first_seen
        self.fix: Remediation | None = None
        self.decision: Happened | None = None
        self.reopened = 0
        self.reopened_in_period = False
        self.note = self.why_unconfirmed = ""
        self.happened: list[Happened] = []

    def apply(self, e, scan, in_period: bool) -> Remediation | None:
        event = e["event"]
        commit, label = (scan["commit_sha"], scan["label"]) if scan else (None, None)
        if e["event"] in ("opened", "seen", "reopened") and e["position"] is not None:
            self.severity, self.line, self.last_seen = e["severity"], e["line"], e["at"]
        if event == "seen":
            if self.state == "unconfirmed":
                self.state, self.note = "open", ""
            return None
        what = Happened(at=e["at"], event=event, commit=commit, label=label, reason=e["reason"], person=e["person"],
                        owner=e["owner"], until=e["until"], decided_on=e["decided_on"])
        if event != "unconfirmed" or not self.happened or self.happened[-1].event != event or self.happened[-1].reason != e["reason"]:
            self.happened.append(what)
        if event == "note":
            self.note = e["reason"]
            if self.fix:
                self.fix.note = e["reason"]
            return None
        was_fixed = self.state == "fixed"
        self.state = "open" if event in ("opened", "reopened") else event
        self.until = e["until"] if event == "accepted_risk" else None
        if event == "opened":
            # A duplicate that was merged into this one can be older.
            self.first_commit = commit if e["at"] <= self.finding.first_seen else None
            self.note = e["reason"]
        elif event == "reopened":
            self.decision = None
            if was_fixed:
                self.reopened += 1
                self.reopened_in_period = self.reopened_in_period or in_period
                self.opened_at = e["at"]
                if self.fix:
                    self.fix.came_back = e["at"]
            self.fix = None
        elif event == "duplicate":
            self.note = e["reason"]
        elif event == "unconfirmed":
            self.note = self.why_unconfirmed = e["reason"]
        elif event in DECIDED:
            self.decision = what
        elif event == "fixed":
            # The day that a person gives counts, but nothing is fixed before it was found.
            at = e["at"]
            if not scan and e["decided_on"]:
                at = min(at, max(self.last_seen, f"{e['decided_on']}T00:00:00.000000+00:00"))
            proof = e["reason"] if scan else f"Confirmed by {e['person']}: {e['reason']}"
            i = self.finding.issue
            self.fix = Remediation(
                finding_id=self.finding.id, severity=self.severity, file=path_of(i), line=self.line, description=i.description,
                first_seen=self.finding.first_seen, first_commit=self.first_commit, opened_at=self.opened_at, fixed_at=at,
                fixed_commit=commit, days_open=_days(self.opened_at, at), proof=proof,
            )
            self.note = ""
            return self.fix
        return None

    def is_open(self, day: str) -> bool:
        return state_on(self.state, self.until, day) in ("open", "unconfirmed")

    def describe(self, end: str) -> LifetimeFinding:
        i, state = self.finding.issue, state_on(self.state, self.until, end[:10])
        return LifetimeFinding(
            id=self.finding.id, state=state, severity=self.severity, file=path_of(i), line=self.line, rule=i.rule_id or "",
            also_found_by=i.also_found_by, description=i.description, cwe=i.cwe, area=i.area,
            first_seen=self.finding.first_seen, first_commit=self.first_commit, last_seen=self.last_seen,
            fixed_at=self.fix.fixed_at if self.fix else None, fixed_commit=self.fix.fixed_commit if self.fix else None,
            days_open=self.fix.days_open if self.fix else _days(self.opened_at, end), times_reopened=self.reopened,
            note=self.note, decision=self.decision,
            ai_says_gone=state == "unconfirmed" and self.why_unconfirmed.startswith(AI_SAYS_GONE),
            ai_takes_back=state == "unconfirmed" and self.why_unconfirmed.startswith(AI_TAKES_BACK), expired=state != self.state, events=self.happened,
        )


def _describe_scan(row, reports: set[str]) -> ScanInHistory:
    report = history.read_evidence(row["evidence"])
    c, m = report.coverage or ScanCoverage(), report.metadata
    return ScanInHistory(
        id=row["id"], scan_id=row["scan_id"], has_report=row["scan_id"] in reports, at=row["at"], label=row["label"],
        commit=row["commit_sha"], branch=row["branch"], uncommitted=bool(row["uncommitted"]), open={},
        files_scanned=c.files_scanned, files_found=c.files_found, ai_files=c.ai.files_reviewed,
        ai_model=describe_models(m) if c.ai.requested else None,
        scanners=[ScannerVersion(name=s.name, version=s.version, status=s.status) for s in c.scanners],
        rules_enabled=c.rules_enabled, rules_total=c.rules_total, rules_version=m.get("rules_version"),
        clarix_version=m.get("clarix_version"), frameworks=list((m.get("framework_editions") or {}).values()), notes=c.notes,
    )


def _compare_coverage(scans: list[ScanInHistory]) -> None:
    """Say of each scan what it checked less than another one did. A drop in findings there may not be a fix."""
    def ran(s: ScanInHistory) -> set[str]:
        return {x.name for x in s.scanners if x.status in ("completed", "partial")}

    if not scans:
        return
    everything = set().union(*map(ran, scans))
    fewest_missed = min(s.files_found - s.files_scanned for s in scans)
    fewest_off = min(s.rules_total - s.rules_enabled for s in scans)
    any_ai = any(s.ai_files for s in scans)
    for s in scans:
        idle = {x.name for x in s.scanners if x.status == "not_applicable"}
        s.checked_less += [f"{name} did not run" for name in sorted(everything - ran(s) - idle)]
        if (missed := s.files_found - s.files_scanned) > fewest_missed:
            s.checked_less.append(f"{missed:,} file{'' if missed == 1 else 's'} not scanned")
        if (off := s.rules_total - s.rules_enabled) > fewest_off:
            s.checked_less.append(f"{off:,} rule{'' if off == 1 else 's'} turned off")
        if any_ai and not s.ai_files:
            s.checked_less.append("No AI review")


def _worst_first(items: Iterable[LifetimeFinding]) -> list[LifetimeFinding]:
    return sorted(items, key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.file, f.line or 0))


def build_lifetime(project_id: str, start: str | None = None, end: str | None = None) -> Lifetime:
    """`start` and `end` are dates such as 2026-12-28, or labels of scans. Raises HistoryError."""
    history.catch_up(project_id)
    with database.connect() as db:
        project = db.execute("SELECT name FROM projects WHERE id = ?", (project_id,)).fetchone()
        if not project:
            raise HistoryError("Project not found.")
        scan_rows = db.execute("SELECT * FROM history_scans WHERE project_id = ? ORDER BY at", (project_id,)).fetchall()
        known = history.findings_in(db, project_id)
        rows = db.execute("SELECT e.* FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.project_id = ? "
                          "ORDER BY e.id", (project_id,)).fetchall()
        reports = {r["id"] for r in db.execute("SELECT id FROM scans WHERE project_id = ? AND report IS NOT NULL", (project_id,))}
        unusable = db.execute("SELECT created_at, history_status FROM scans WHERE project_id = ? AND report IS NOT NULL "
                              "AND history_status != 'recorded'", (project_id,)).fetchall()
    after, start_name = _limit(start, scan_rows, last=False)
    until, end_name = _limit(end, scan_rows, last=True)
    if after and until and after > until:
        raise HistoryError("The period ends before it starts.")
    made_at = history.now()
    # The clock of the computer that made a report can be ahead.
    latest = max([made_at, *(r["at"] for r in scan_rows)])
    closing = min(until, latest) if until else latest
    period = (f"From {start_name or 'the first scan'} to {end_name or 'now'}" if start_name or end_name else "All time")

    def in_period(at: str) -> bool:
        return (after is None or at > after) and at <= closing

    tracks = {f.id: _Track(f) for f in known}
    from_scan: dict[int, list] = defaultdict(list)
    for e in rows:
        if e["history_scan_id"] is not None:
            from_scan[e["history_scan_id"]].append(e)
    decisions = sorted((e for e in rows if e["history_scan_id"] is None), key=lambda e: e["at"])
    fixes: list[Remediation] = []
    scans: list[ScanInHistory] = []

    def replay(events, scan) -> None:
        for e in events:
            track = tracks[e["finding_id"]]
            fix = track.apply(e, scan, in_period(e["at"]))
            if fix and track.counted == "app" and in_period(e["at"]):
                fixes.append(fix)

    for row in scan_rows:
        if row["at"] > closing:
            break
        replay([e for e in decisions if e["at"] <= row["at"]], None)
        decisions = [e for e in decisions if e["at"] > row["at"]]
        replay(from_scan[row["id"]], row)
        # The scan that a period starts after is shown too, to compare with.
        if in_period(row["at"]) or row["at"] == after:
            s = _describe_scan(row, reports)
            day = row["at"][:10]
            app = [t for t in tracks.values() if t.counted == "app"]
            s.open = by_severity(t.severity for t in app if t.is_open(day))
            s.unconfirmed = sum(t.state == "unconfirmed" for t in app)
            events = [e["event"] for e in from_scan[row["id"]] if tracks[e["finding_id"]].counted == "app"]
            s.opened, s.fixed = events.count("opened"), events.count("fixed")
            s.reopened = events.count("reopened")
            scans.append(s)
    replay([e for e in decisions if e["at"] <= closing], None)
    _compare_coverage(scans)

    seen = [t for t in tracks.values() if t.state]
    today = closing[:10]
    app = [t for t in seen if t.counted == "app"]
    described = _worst_first(t.describe(closing) for t in app)
    open_now = [t for t in app if t.is_open(today)]
    states = [state_on(t.state, t.until, today) for t in app]
    unconfirmed = [t for t in app if t.state == "unconfirmed"]
    summary = Summary(
        open=len(open_now), open_by_severity=by_severity(t.severity for t in open_now), unconfirmed=len(unconfirmed),
        unconfirmed_ai=sum(t.finding.issue.source == "llm" for t in unconfirmed),
        found=sum(in_period(t.finding.first_seen) for t in app if t.state != "duplicate"), duplicate=states.count("duplicate"),
        fixed=len({f.finding_id for f in fixes if not f.came_back}), reopened=sum(t.reopened_in_period for t in app),
        **{s: states.count(s) for s in DECIDED},
        open_elsewhere=sum(t.counted == "elsewhere" and t.is_open(today) for t in seen),
        open_quality=sum(t.counted == "quality" and t.is_open(today) for t in seen),
    )
    days: dict[str, list[int]] = defaultdict(list)
    for f in fixes:
        days[f.severity].append(f.days_open)
    decided = [t.describe(closing) for t in seen if t.decision and t.state in DECIDED]
    return Lifetime(
        project_id=project_id, project=project["name"], generated_at=made_at, start=after, end=until, period=period,
        summary=summary, scans=scans,
        remediations=sorted(fixes, key=lambda f: (f.fixed_at, SEVERITY_ORDER.index(f.severity)), reverse=True),
        days_to_fix=[DaysToFix(severity=s, fixes=len(days[s]), median_days=median(days[s]))
                     for s in reversed(SEVERITY_ORDER) if s in days],
        reopened=[f for f in described if f.id in {t.finding.id for t in app if t.reopened_in_period}],
        oldest_open=sorted((f for f in described if f.state in ("open", "unconfirmed")), key=lambda f: f.first_seen)[:_OLDEST],
        decided=_worst_first(decided), findings=described,
        not_included=[f"The scan of {r['created_at'][:10]}: {r['history_status']}" for r in unusable],
    )


class ProjectSummary(BaseModel):
    id: str
    name: str
    addresses: list[str]  # its repository and folders
    scans: int  # in the history, also those whose report was deleted
    reports: int
    open: int
    last_scan: str | None = None
    # Another project of the same repository, which the person can join with this one.
    same_as: str | None = None


def list_projects() -> list[ProjectSummary]:
    history.catch_up()
    today = history.now()[:10]
    with database.connect() as db:
        rows = db.execute(
            "SELECT p.id, p.name, count(h.id) AS scans, max(h.at) AS last_scan, k.project_id AS same_as, "
            "(SELECT count(*) FROM scans s WHERE s.project_id = p.id AND s.report IS NOT NULL) AS reports "
            "FROM projects p LEFT JOIN history_scans h ON h.project_id = p.id "
            "LEFT JOIN project_keys k ON k.key = p.remote AND k.project_id != p.id "
            "GROUP BY p.id ORDER BY last_scan DESC, p.created_at DESC").fetchall()
        result = []
        for row in rows:
            keys = db.execute("SELECT key FROM project_keys WHERE project_id = ? ORDER BY key", (row["id"],)).fetchall()
            found = history.findings_in(db, row["id"])
            result.append(ProjectSummary(
                id=row["id"], name=row["name"], addresses=[k["key"] for k in keys if not k["key"].startswith("project:")],
                scans=row["scans"], reports=row["reports"], last_scan=row["last_scan"], same_as=row["same_as"],
                open=sum(f.state_on(today) in ("open", "unconfirmed") and _counts(f.issue) == "app" for f in found)))
    return result


@dataclass
class ProjectState:
    """Where a project stands after its last scan, counted as in `list_projects`. For the report on that scan."""
    open: set[int]  # places in `compare.findings` of the report, of what counts as open
    new: set[int]  # the part of `open` that this scan found first, or that came back in it
    earlier: list[ComparedFinding]  # open, but not reported by this scan
    fixed: list[ComparedFinding]  # this scan showed it
    all_fixed: list[Issue]  # by any scan or person


def state_after(scan_id: str) -> ProjectState | None:
    """None when the scan is not the last one of its project, or is not in the history."""
    with database.connect() as db:
        row = db.execute("SELECT project_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row or not row["project_id"]:
        return None
    project_id = row["project_id"]
    history.catch_up(project_id)
    with database.connect() as db:
        rows = db.execute("SELECT id, scan_id FROM history_scans WHERE project_id = ? ORDER BY at", (project_id,)).fetchall()
        if not rows or rows[-1]["scan_id"] != scan_id:
            return None
        known = {f.id: f for f in history.findings_in(db, project_id)}
        # In the order that they happened, so the last reason is the one that counts.
        reasons = {e["finding_id"]: e["reason"] for e in db.execute(
            "SELECT e.finding_id, e.reason FROM finding_events e JOIN findings f ON f.id = e.finding_id "
            "WHERE f.project_id = ? AND e.event = 'unconfirmed' ORDER BY e.id", (project_id,))}
        # A scan that was continued is in the history once for each part.
        parts = [r["id"] for r in rows if r["scan_id"] == scan_id]
        events = db.execute("SELECT finding_id, history_scan_id, event, position FROM finding_events "
                            f"WHERE history_scan_id IN ({', '.join('?' * len(parts))})", parts).fetchall()
    today = history.now()[:10]
    is_open = {f.id for f in known.values() if f.state_on(today) in ("open", "unconfirmed")}
    here = {e["finding_id"]: e["position"] for e in events if e["position"] is not None and e["history_scan_id"] == parts[-1]}
    fixed = {e["finding_id"] for e in events if e["event"] == "fixed"}
    return ProjectState(
        open={place for id_, place in here.items() if id_ in is_open},
        new={here[e["finding_id"]] for e in events if e["event"] in ("opened", "reopened") and e["finding_id"] in is_open & here.keys()},
        earlier=[ComparedFinding(issue=f.issue, reason=reasons.get(f.id, "") if f.state == "unconfirmed" else
                                 "The AI did not report this again, but the file has not changed." if f.issue.source == "llm" else "")
                 for f in known.values() if f.id in is_open and f.id not in here],
        fixed=[ComparedFinding(issue=f.issue) for f in known.values() if f.id in fixed and f.state == "fixed"],
        all_fixed=[f.issue for f in known.values() if f.state == "fixed"],
    )
