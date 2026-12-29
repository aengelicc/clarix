"""What the PDF and Word reports say, in the order that people read it.

The first page is for people who decide: the result, how sure it is, and what
the scan cannot tell. The technical part follows. Everything here is plain text,
so the code that writes the files has to escape it. Like the audit report, it is
evidence about one scan and never says that a project is compliant.
"""
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal, get_args

from app.core.models import SEVERITY_ORDER, Issue, ProjectReport, ScanCoverage, WebRoute
from app.services import lifetime
from app.services.ai_review import describe_models
from app.services.audit_report import ROUTE_STATUS, SCANNER_STATUS, STATUS, is_quality
from app.services.compare import ComparedFinding, Comparison, facts, findings, path_of
from app.services.fix_plan import build_plan
from app.services.frameworks import Framework, checklist, in_report, reported
from app.services.load_test import LoadTestResult
from app.services.report_charts import SEVERITY_COLORS, Chart, Part, bars, score, stacked, whole
from app.services.sarif import CLARIX_VERSION

Detail = Literal["all", "serious"]
DETAILS: tuple[Detail, ...] = get_args(Detail)

PAGE_WIDTH = 504.0  # points between the margins of a Letter page, in both files
_WORST_FIRST = list(reversed(SEVERITY_ORDER))
_SERIOUS = ("critical", "high")
_TOP_RISKS = 5
_MAX_TASKS = 30
_MAX_ELSEWHERE = 200
_MAX_ROUTES = 500
_MAX_FILES = 200


# --- the parts of a document -------------------------------------------------------------


@dataclass
class Banner:
    title: str
    project: str
    details: list[str]


@dataclass
class Heading:
    text: str
    level: int = 1
    new_page: bool = False


@dataclass
class Para:
    text: str
    style: Literal["body", "lead", "note", "label"] = "body"


@dataclass
class Bullets:
    items: Sequence[str]


@dataclass
class Tile:
    value: str
    label: str
    severity: str = ""


@dataclass
class Tiles:
    items: Sequence[Tile]


@dataclass
class Picture:
    title: str
    chart: Chart


@dataclass
class Pair:
    """Two charts next to each other."""
    left: Picture
    right: Picture


@dataclass
class Box:
    title: str
    text: str


@dataclass
class Risk:
    """One line of the list of most serious findings."""
    severity: str
    text: str
    place: str
    evidence: str
    number: int  # of the finding in the technical part


@dataclass
class Risks:
    items: Sequence[Risk]


@dataclass
class Table:
    head: Sequence[str]
    rows: Sequence[Sequence[str]]
    widths: Sequence[float]  # parts of the page width
    mono: frozenset[int] = frozenset()  # columns with code


@dataclass
class Finding:
    number: int
    severity: str
    place: str
    tags: list[str]
    text: str
    extra: list[tuple[str, str]] = field(default_factory=list)  # label and text


@dataclass
class Contents:
    """The list of sections, with links."""


Block = Banner | Heading | Para | Bullets | Tiles | Picture | Pair | Box | Risks | Table | Finding | Contents


@dataclass
class Document:
    title: str
    project: str
    date: str
    blocks: list[Block]


# --- words ----------------------------------------------------------------------------------


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def _is(n: int) -> str:
    return "is" if n == 1 else "are"


def _when(at: str) -> str:
    try:
        moment = datetime.fromisoformat(at)
    except ValueError:
        return at
    return f"{moment:%B} {moment.day}, {moment.year}, {moment:%H:%M} UTC"


def _place(item) -> str:
    return f"{item.file}:{item.line}" if item.line else item.file


def _first_sentence(text: str, limit: int = 210) -> str:
    text = " ".join(text.split())
    end = re.search(r"(?<=[a-z0-9)'\"`])(?:\.(?= [A-Z])|:(?= - ))", text)
    if end and end.start() >= 40:
        text = text[: end.start()] + "."
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"


_CLAIM = re.compile(r"\b(?:compliant|complies|certified|meets? (?:all|the|every)\b[^.]*\brequirements)\b", re.IGNORECASE)


def _assessment(report: ProjectReport) -> list[Block]:
    text = report.overall_assessment.strip()
    if not text or not (report.coverage and report.coverage.ai.requested):
        return []
    out: list[Block] = [Heading("Assessment by the AI", 2)]
    if _CLAIM.search(text):
        return [*out, Para("The AI's assessment is left out here, because it uses words about compliance that a scan cannot "
                           "support. It is in the JSON report.", "note")]
    out.append(Para("Written by the AI that reviewed the code. Nobody has checked it.", "note"))
    return out + [Para(p.strip()) for p in text.split("\n\n") if p.strip()]


# --- how sure a finding is ---------------------------------------------------------------------


Evidence = Literal["rule", "confirmed", "unconfirmed", "disputed"]
# One color from dark to light for how much supports a finding, and gray for what the AI itself doubts.
_EVIDENCE: dict[Evidence, tuple[str, str]] = {
    "confirmed": ("AI finding, a second AI look agrees", "#13233f"),
    "rule": ("Matched by a rule or scanner", "#2b62ad"),
    "unconfirmed": ("Unconfirmed AI finding", "#84b9f3"),
    "disputed": ("Disputed by a second AI look", "#c5ccd6"),
}


def evidence(issue: Issue) -> Evidence:
    verdict = issue.second_look.verdict if issue.second_look else None
    if verdict == "disputed":
        return "disputed"
    if issue.source != "llm":
        return "rule"
    return "confirmed" if verdict == "confirmed" else "unconfirmed"


def _rank(issue: Issue) -> tuple:
    return (-SEVERITY_ORDER.index(issue.severity.value), list(_EVIDENCE).index(evidence(issue)), issue.file, issue.line or 0)


def _severity_parts(issues: Iterable[Issue], severities: Sequence[str] = _WORST_FIRST) -> list[Part]:
    count = Counter(i.severity.value for i in issues)
    return [Part(s.capitalize(), count[s], SEVERITY_COLORS[s]) for s in severities]


# --- findings, with one entry for each problem ----------------------------------------------------


def _entries(issues: Iterable[Issue]) -> list[list[Issue]]:
    """Findings of one rule with the same advice are one entry with many places."""
    groups: dict[tuple, list[Issue]] = defaultdict(list)
    for i in sorted(issues, key=_rank):
        same = (i.rule_id, i.description, i.recommendation) if i.rule_id and not i.design and not i.second_look else (id(i),)
        groups[(i.severity, *same)].append(i)
    return list(groups.values())


def _with_advice(issues: Sequence[Issue], full: Iterable[Issue]) -> list[Issue]:
    """The same findings with the advice and second AI look from the full reports, which the history does not keep.

    Several findings in a file can have the same words. When it is not clear which one is meant, only what they all say is used.
    """
    def key(i: Issue) -> tuple:
        return path_of(i), i.rule_id, i.category, i.description

    alike: dict[tuple, list[Issue]] = defaultdict(list)
    for i in full:
        alike[key(i)].append(i)
    out = []
    for issue in issues:
        same = alike.get(key(issue), [])
        same = [i for i in same if (i.line, i.severity) == (issue.line, issue.severity)] or same
        known = {name: getattr(same[0], name) for name in ("recommendation", "second_look")
                 if same and all(getattr(i, name) == getattr(same[0], name) for i in same)}
        out.append(issue.model_copy(update=known))
    return out


def _places(issues: Sequence[Issue], limit: int | None = None) -> str:
    lines: dict[str, list[str]] = {}
    for i in issues[:limit]:
        lines.setdefault(i.file, []).append(str(i.line) if i.line else "")
    text = "; ".join(f"{file}: {', '.join(n for n in numbers if n)}" if any(numbers) else file for file, numbers in lines.items())
    return text + (f"; and {len(issues) - limit:,} more in the JSON report" if limit and len(issues) > limit else "")


def _finding(number: int, group: Sequence[Issue], frameworks: Sequence[Framework], new: set[int], all_places: bool, reason: str = "") -> Finding:
    first = group[0]
    look, design = first.second_look, first.design
    tags = [_EVIDENCE[evidence(first)][0]]
    fresh = sum(id(i) in new for i in group)
    if fresh:
        tags.append("New" if fresh == len(group) else f"{fresh:,} new")
    text = f"{design.title}. {first.description}" if design else first.description
    extra = []
    if design:
        extra += [(label, value) for label, value in (
            ("Why it matters", design.why), ("Now", design.present), ("Proposed", design.proposed),
            ("Probably intended", design.intended and f"{design.intended_in} says: {design.intended}"),
        ) if value]
    if len(group) > 1:
        extra.append(("Places", _places(group, None if all_places else 25)))
    if first.other_places:
        extra.append(("Also", ", ".join(_place(p) for p in first.other_places)))
    if look:
        verdict = {"confirmed": "agrees", "disputed": "disagrees", "unsure": "is not sure"}[look.verdict]
        extra.append((f"Second AI look {verdict}", look.reason + (f" See {_place(look.proof)}." if look.proof else "")))
    if reason:
        extra.append(("Status", reason))
    steps = " ".join(f"({n}) {step}" for n, step in enumerate(design.steps, 1)) if design else ""
    extra.append(("Fix", steps or first.recommendation))
    about = [r for framework in frameworks for r in framework.refs_of(first)]
    if first.cwe:
        about.insert(0, first.cwe)
    if first.rule_id:
        about.append(f"found by {', '.join([first.rule_id, *first.also_found_by])}")
    if about:
        extra.append(("References", "; ".join(about)))
    return Finding(number, first.severity.value, _place(first) if len(group) == 1 else f"{len(group):,} places", tags, text,
                   [(label, value) for label, value in extra if value])


def _folder(issue: Issue) -> str:
    folder = issue.file.replace("\\", "/").split("/")[:-1]
    return "/".join(folder[:2]) if folder else ("Whole project" if "." not in issue.file else "Top folder")


# --- the report -------------------------------------------------------------------------------------


class _Report:
    def __init__(self, report: ProjectReport, comparison: Comparison | None, framework: str | None, detail: Detail,
                 sha256: str, load_test: LoadTestResult | None, project: lifetime.ProjectState | None):
        if not report.coverage:
            raise ValueError("This report was made by a version of Clarix that did not record what it checked. Scan again.")
        self.report, self.comparison, self.framework, self.project = report, comparison, framework, project
        self.coverage: ScanCoverage = report.coverage
        self.detail, self.sha256, self.load_test = detail, sha256, load_test
        self.chosen = in_report(report, framework)
        self.frameworks = reported(report, framework)

        every = findings(report)
        self.open = sorted((i for i in every if self._wanted(i) and i.area == "app"), key=_rank)
        self.elsewhere = sorted((i for i in every if self._wanted(i) and i.area != "app"),
                                key=lambda i: (i.weakness != "secret", *_rank(i)))
        self.quality = [i for i in every if is_quality(i) and i.area == "app"]
        self.other = sum(not self._wanted(i) and not is_quality(i) for i in every)
        self.accepted = [s for s in self.coverage.suppressed if self._wanted(s.issue)]
        self.unconfirmed = self._pick(comparison.unconfirmed) if comparison else []
        self.fixed = self._pick(comparison.fixed) if comparison else []
        self.new = {id(f.issue) for f in comparison.new} if comparison else set()
        # Of the open findings in this scan, those that the project counts.
        self.counted, self.critical = len(self.open), sum(i.severity.value == "critical" for i in self.open)
        if project:
            earlier = self._pick(project.earlier)
            advised = _with_advice([f.issue for f in earlier], [f.issue for f in self.unconfirmed])
            self.unconfirmed = [f.model_copy(update={"issue": issue}) for f, issue in zip(earlier, advised, strict=True)]
            self.fixed = self._pick(project.fixed)
            self.new = {id(i) for n, i in enumerate(every) if n in project.new}
            ids = {id(i) for n, i in enumerate(every) if n in project.open}
            counted = [i for i in self.open if id(i) in ids]
            self.counted, self.critical = len(counted), sum(i.severity.value == "critical" for i in counted)
        self.serious = [i for i in self.open if i.severity.value in _SERIOUS]
        self.count = Counter(i.severity.value for i in self.open)
        self.secrets = [i for i in [*self.open, *self.elsewhere] if i.weakness == "secret"]
        self.entries = _entries(self.open)
        self.numbers = {id(i): n for n, group in enumerate(self.entries, 1) for i in group}

    def _wanted(self, issue: Issue) -> bool:
        return bool(self.chosen.refs_of(issue)) if self.chosen else not is_quality(issue)

    def _pick(self, items: Sequence[ComparedFinding]) -> list[ComparedFinding]:
        return [f for f in items if self._wanted(f.issue) and f.issue.area == "app"]

    # --- for people who decide

    def first_page(self) -> Iterator[Block]:
        scan = facts(self.report)
        yield Banner("Code assessment report", self.report.repo_name, [x for x in (
            f"Scanned {_when(scan.generated_at)}",
            f"Commit {scan.commit[:12]}{' with uncommitted changes' if scan.uncommitted else ''}" if scan.commit else "",
            self.chosen.name if self.chosen else "All findings",
        ) if x])
        yield Para("Bottom line", "label")
        yield Para(self._bottom_line(), "lead")
        for text in filter(None, (self._certainty(), self._totals())):
            yield Para(text)
        c = self.coverage
        yield Tiles([
            Tile(f"{self.count['critical']:,}", "Critical, in this scan", "critical"),
            Tile(f"{self.count['high']:,}", "High, in this scan", "high"),
            Tile(f"{len(self.open):,}", "Open findings in this scan"),
            Tile(f"{100 * c.files_scanned // c.files_found if c.files_found else 0}%", f"Of {_count(c.files_found, 'source file')} checked with rules"),
        ])
        count = Counter(evidence(i) for i in self.serious)
        half = (PAGE_WIDTH - 24) / 2
        yield Pair(Picture("Risk score, set by the worst security finding", score(self.report.overall_risk_score, half)),
                   Picture("What supports the critical and high findings",
                           whole([Part(label, count[key], color) for key, (label, color) in _EVIDENCE.items()], half)))
        if self.serious:
            yield Para("Most serious findings", "label")
            yield Risks([Risk(i.severity.value, _first_sentence(i.design.title if i.design else i.description, 190), _place(i),
                              _EVIDENCE[evidence(i)][0], self.numbers[id(i)]) for i in self._top()])
        yield Box("What this report cannot tell you", self._limits())

    def _top(self) -> list[Issue]:
        """The worst findings, one for each entry, without those that the AI doubts itself."""
        firsts = [group[0] for group in self.entries if group[0].severity.value in _SERIOUS]
        return [i for i in firsts if evidence(i) != "disputed"][:_TOP_RISKS]

    def _bottom_line(self) -> str:
        critical, high = self.count["critical"], self.count["high"]
        about = f" that concern {self.chosen.name}" if self.chosen else ""
        if critical:
            return (f"{_count(critical, 'critical finding')}{about} {_is(critical)} open"
                    f"{f', and {high:,} more {_is(high)} rated high' if high else ''}. "
                    "Check the critical ones against the code first, and fix those that hold up before the next release.")
        if high:
            return (f"No critical findings{about}, but {_count(high, 'finding')} rated high {_is(high)} open. "
                    "Plan the fixes for those first.")
        if self.open:
            return f"No critical or high findings{about}. {_count(len(self.open), 'finding')} of lower severity {_is(len(self.open))} open."
        return f"The scan reported no open findings{about}. That does not prove that there are no problems."

    def _certainty(self) -> str:
        count = Counter(evidence(i) for i in self.serious)
        if not (n := count["unconfirmed"]):
            return ""
        return (f"{n:,} of the {len(self.serious):,} critical and high findings {_is(n)} unconfirmed: the AI reported them, and "
                    "neither a rule, a scanner nor a second AI look supports them yet. Some will turn out to be wrong.")

    def _totals(self) -> str:
        text = ""
        n, new = len(self.unconfirmed), sum(id(i) in self.new for i in self.open)
        if self.project:
            total = n + self.counted
            critical = self.critical + sum(f.issue.severity.value == "critical" for f in self.unconfirmed)
            text += (f"The whole project has {_count(total, 'open finding')}{f' that concern {self.chosen.name}' if self.chosen else ''}, "
                     f"{critical:,} of them critical: {self.counted:,} from this scan and {n:,} from earlier scans that could not be confirmed as fixed. ")
            if aside := len(self.open) - self.counted:
                text += (f"{_count(aside, 'finding')} of this scan {_is(aside)} not in that total, because a person decided about "
                         f"{'it' if aside == 1 else 'them'} or {'it is' if aside == 1 else 'they are'} the same problem as another. ")
            every_fix = sum(self._wanted(i) and i.area == "app" for i in self.project.all_fixed)
            return (text + f"This scan found {new:,} that {_is(new)} new or came back, and showed that {len(self.fixed):,} "
                    f"{'was' if len(self.fixed) == 1 else 'were'} fixed."
                    + (f" Over all scans, {every_fix:,} {_is(every_fix)} fixed." if every_fix != len(self.fixed) else ""))
        if self.unconfirmed:
            text += (f"{'One more finding' if n == 1 else f'Another {n:,} findings'} from earlier could not be confirmed as fixed. "
                     f"{'It still counts' if n == 1 else 'They still count'} as open, which makes {n + len(self.open):,}. ")
        if self.comparison:
            text += (f"Since the scan of {_when(self.comparison.earlier.generated_at)}, {len(self.fixed):,} were fixed and {new:,} are new. "
                     "These numbers compare two scans only. The history of a project follows every finding over all its scans, so it can differ.")
        return text.strip()

    def _limits(self) -> str:
        c = self.coverage
        gaps = len(c.notes)
        text = ("A scan can find problems. It cannot prove that there are no others, or that a law, a standard or a control is met. "
                "This report is evidence for an assessment, not a certificate. ")
        text += (f"The scan also left {_count(gaps, 'gap')}, listed under \"What was not checked\". " if gaps else
                 "Every source file was checked with every rule. ")
        if not c.ai.requested:
            text += "No AI review was done, so only patterns that a rule or scanner knows were found. "
        return text + "It did not test the running application, the git history, or how the organization works."

    def decision_page(self) -> Iterator[Block]:
        yield Heading("What to do first", new_page=True)
        yield Table(("", "Step", "Why"), [(str(n), step, why) for n, (step, why) in enumerate(self._steps(), 1)], (0.05, 0.45, 0.5))
        yield Heading("The findings at a glance")
        half = (PAGE_WIDTH - 24) / 2
        folders: dict[str, list[Issue]] = defaultdict(list)
        for i in self.serious:
            folders[_folder(i)].append(i)
        worst = sorted(folders.items(), key=lambda f: (-len(f[1]), f[0]))[:7]
        by_severity = Picture("Open findings by severity", bars(_severity_parts(self.open), half, 60))
        if worst:
            yield Pair(by_severity, Picture("Folders with the most critical and high findings", stacked(
                [(name, _severity_parts(issues, _SERIOUS)) for name, issues in worst], half)))
        else:
            yield by_severity
        if self.comparison:
            # Counted from the open findings, because the comparison can list one that is now part of another as remaining.
            new = sum(id(i) in self.new for i in self.open)
            since = [("Fixed", len(self.fixed), "#2b62ad"), ("New or came back" if self.project else "New", new, "#cf3f2a"),
                     ("Still open", self.counted - new, "#9aa7b8"), ("Not confirmed as fixed", len(self.unconfirmed), "#ee9558")]
            yield Picture("What this scan changed in the project" if self.project else
                          f"Since the scan of {_when(self.comparison.earlier.generated_at)}",
                          bars([Part(*x) for x in since], PAGE_WIDTH, 120))
        yield Picture("Controls of each framework, by what the scan shows", self._controls_chart())
        yield Para("\"No findings\" means that every mapped check ran and reported nothing. It does not mean that a control is met.", "note")
        yield from _assessment(self.report)

    def _steps(self) -> Iterator[tuple[str, str]]:
        critical = [i for i in self.open if i.severity.value == "critical"]
        if critical:
            holds = sum(evidence(i) in ("rule", "confirmed") for i in critical)
            yield (f"Have an engineer check the {_count(len(critical), 'critical finding')} against the code.",
                   f"{_count(holds, 'critical finding')} {'has' if holds == 1 else 'have'} support beyond the first AI reading. "
                   "Start there, then settle the rest.")
        if self.secrets:
            n = len(self.secrets)
            yield (f"Check {_count(n, 'possible password or key').replace('password or keys', 'passwords or keys')} in the code, tests "
                   "and documentation, and replace each real one.",
                   "A real one is exposed wherever it is written, and stays in the git history after it is deleted.")
        if high := self.count["high"]:
            yield (f"Work through the {_count(high, 'high finding')} with the fix plan in this report.",
                   "The plan groups findings with one cause, so one change can close many of them.")
        if self.unconfirmed:
            yield (f"Settle the {_count(len(self.unconfirmed), 'finding')} not confirmed as fixed.",
                   "The latest scan did not report them again, which is not proof of a fix.")
        if self.coverage.notes:
            yield ("Decide which gaps in this scan matter to you.", "Nothing is known about what was not checked.")
        yield "Scan again after the fixes.", "Only a later scan that looks for the same problem shows that it is gone."

    def _controls_chart(self) -> Chart:
        colors = {"fail": "#13233f", "incomplete": "#2b62ad", "no_findings": "#84b9f3", "not_checked": "#c5ccd6"}
        rows = []
        for framework in self.frameworks:
            used = checklist(self.report, framework)
            count = Counter(c.status if c.status in colors else "not_checked" for c in used.items)
            rows.append((framework.name if len(framework.name) < 22 else used.label or framework.name, [Part(STATUS[s], count[s], color) for s, color in colors.items()]))
        return stacked(rows, PAGE_WIDTH, share=True)

    # --- for people who fix

    def technical(self) -> Iterator[Block]:
        yield Heading("Contents")
        yield Contents()
        yield from self._scope()
        yield from self._gaps()
        yield from self._controls()
        yield from self._plan()
        yield from self._findings()
        yield from self._not_confirmed()
        yield from self._outside_the_application()
        yield from self._marks()
        yield from self._fixed()
        yield from self._structure()
        yield from self._routes()
        yield from self._how_to_read()

    def _scope(self) -> Iterator[Block]:
        c, scan = self.coverage, facts(self.report)
        yield Heading("What was scanned", new_page=True)
        rows = [("Project", self.report.repo_name), ("Scan finished", _when(scan.generated_at))]
        if scan.commit:
            rows.append(("Commit", scan.commit + (", with changes that were not committed" if scan.uncommitted else "")))
        if scan.source_sha256:
            rows.append(("Fingerprint of the scanned files (SHA-256)", scan.source_sha256))
        if self.comparison:
            earlier = self.comparison.earlier
            rows.append(("Compared with the scan of", _when(earlier.generated_at) + (f", commit {earlier.commit}" if earlier.commit else "")))
        rows += [("Source files scanned", f"{c.files_scanned:,} of {c.files_found:,}"),
                 ("Clarix", f"{CLARIX_VERSION}, {c.rules_enabled} of {c.rules_total} rules turned on"),
                 ("AI review", f"{_count(c.ai.files_reviewed, 'file')}, with {describe_models(self.report.metadata)}"
                  if c.ai.requested else "Not used")]
        if self.sha256:
            rows.append(("Fingerprint of the full JSON report (SHA-256)", self.sha256))
        yield Table(("Item", "Value"), rows, (0.35, 0.65))
        if c.scanners:
            yield Heading("Scanners", 2)
            yield Table(("Scanner", "Version", "Result", "Findings before merging"), [
                (s.name, s.version or "Not reported", SCANNER_STATUS[s.status] + (f": {s.detail}" if s.detail else ""), f"{s.findings:,}")
                for s in c.scanners], (0.2, 0.17, 0.43, 0.2))
        if self.report.languages:
            yield Heading("Languages", 2)
            yield Table(("Language", "Files", "Lines"), [
                (x.language, f"{x.file_count:,}", f"{x.line_count:,}") for x in self.report.languages], (0.4, 0.3, 0.3))

    def _gaps(self) -> Iterator[Block]:
        c = self.coverage
        yield Heading("What was not checked")
        yield Bullets(c.notes) if c.notes else Para("Every source file was checked with every rule.")
        if self.comparison and self.comparison.notes:
            yield Para("Differences between the two scans:")
            yield Bullets(self.comparison.notes)
        missed = [*c.source_left_out, *c.files_not_scanned, *c.files_partly_scanned, *c.files_unread, *c.ai.files_failed, *c.ai.files_not_reviewed]
        if missed:
            yield Table(("File or folder", "Reason"), [(f.path, f.reason) for f in missed[:_MAX_FILES]], (0.55, 0.45), frozenset({0}))
        if len(missed) > _MAX_FILES:
            yield Para(f"{len(missed) - _MAX_FILES:,} more are in the JSON report.", "note")
        left_out = []
        if c.ai.left_out:
            names = {"tests": "test", "docs": "documentation", "data": "JSON and XML"}
            left_out.append(f"The AI review was about the application code. It left out {', '.join(f'{n:,} {names[k]} files' for k, n in c.ai.left_out.items())}, "
                            "which the rules and scanners did check.")
        if c.excluded_directories:
            left_out.append(f"Folders: {', '.join(c.excluded_directories)}.")
        left_out.append(f"{_count(c.hidden_files, 'hidden file')}, {_count(c.gitignored_files, 'file')} in .gitignore and "
                        f"{_count(c.unsupported_files, 'file')} that {_is(c.unsupported_files)} not source code.")
        yield Para("Left out by design:")
        yield Bullets(left_out)
        yield Para("The scan did not test the security of the running application, the git history, or how the organization works.")

    def _controls(self) -> Iterator[Block]:
        yield Heading("Controls")
        yield Para("A finding counts for every control that it concerns. No result here says that a control is met.", "note")
        for framework in self.frameworks:
            used = checklist(self.report, framework)
            yield Heading(framework.name, 2)
            yield Para(" ".join(filter(None, (used.disclaimer or framework.disclaimer, used.upcoming))), "note")
            yield Table(("Control", "Title", "Result", "Findings", "Worst"), [
                (c.section, c.title, STATUS.get(c.status, "Not checked") + (f". {c.reason}" if c.reason else ""), f"{c.findings_count:,}", (c.worst_severity or "").capitalize())
                for c in used.items], (0.18, 0.3, 0.32, 0.1, 0.1))

    def _plan(self) -> Iterator[Block]:
        plan = build_plan(self.report, self.framework)
        if not plan.tasks:
            return
        yield Heading("Fix plan")
        yield Para(f"Findings with one cause are one task. These are the first {min(_MAX_TASKS, len(plan.tasks)):,} of {_count(len(plan.tasks), 'task')}, "
                   "worst first. They include findings about speed and structure. Clarix has the full plan under \"Fix plan\".", "note")
        yield Table(("Task", "Severity", "What", "Findings", "First step"), [
            (t.id, t.severity.value.capitalize(), t.title, f"{t.findings:,}", _first_sentence(t.steps[0], 200) if t.steps else "")
            for t in plan.tasks[:_MAX_TASKS]], (0.08, 0.11, 0.33, 0.11, 0.37))

    def _findings(self) -> Iterator[Block]:
        yield Heading("Open findings", new_page=True)
        if not self.open:
            yield Para("None.")
            return
        yield Para("The findings with the most support come first within each severity. The numbers are for this report only. "
                   "Findings of one rule with the same advice share a number.", "note")
        short = self.detail == "serious"
        by_severity: dict[str, list[tuple[int, list[Issue]]]] = defaultdict(list)
        for n, group in enumerate(self.entries, 1):
            by_severity[group[0].severity.value].append((n, group))
        for severity, entries in by_severity.items():
            total = sum(len(group) for _, group in entries)
            yield Heading(f"{severity.capitalize()} ({total:,})", 2)
            if short and severity not in _SERIOUS:
                folders = Counter(_folder(i) for _, group in entries for i in group)
                yield Para("This report has only the numbers. The report with all findings, and the JSON report, have each one.", "note")
                yield Table(("Folder", "Findings"), [(name, f"{n:,}") for name, n in folders.most_common(15)]
                            + ([("Other folders", f"{sum(n for _, n in folders.most_common()[15:]):,}")] if len(folders) > 15 else []),
                            (0.8, 0.2), frozenset({0}))
                continue
            for n, group in entries:
                yield _finding(n, group, self.frameworks, self.new, all_places=not short)

    def _not_confirmed(self) -> Iterator[Block]:
        if not self.unconfirmed:
            return
        yield Heading("Not confirmed as fixed")
        yield Para("An earlier scan reported these. The latest scan did not, but it could not have shown them or cannot settle it. "
                   "They count as open.", "note")
        issues = [f.issue for f in self.unconfirmed]
        yield _severity_table([("Not confirmed as fixed", issues)])
        shown = [f for f in self.unconfirmed if self.detail == "all" or f.issue.severity.value in _SERIOUS]
        for n, f in enumerate(sorted(shown, key=lambda f: _rank(f.issue)), len(self.entries) + 1):
            yield _finding(n, [f.issue], self.frameworks, set(), True, f.reason)
        if len(shown) < len(self.unconfirmed):
            yield Para(f"{len(self.unconfirmed) - len(shown):,} more of lower severity are in the report with all findings.", "note")

    def _outside_the_application(self) -> Iterator[Block]:
        if not self.elsewhere:
            return
        yield Heading("In tests and documentation")
        yield Para("These are not counted as open, because this code does not run in the application. A real password or key in it is "
                   "still exposed, so check those.", "note")
        yield _severity_table([(name, [i for i in self.elsewhere if i.area == area]) for name, area in (("Tests", "tests"), ("Documentation", "docs"))])
        secrets = [i for i in self.elsewhere if i.weakness == "secret"]
        if secrets:
            yield Para("Possible passwords and keys:")
            yield Table(("Place", "Finding"), [(_place(i), i.description) for i in secrets[:_MAX_ELSEWHERE]], (0.5, 0.5), frozenset({0}))
        yield Para(f"The JSON report has all {len(self.elsewhere):,}.", "note")

    def _marks(self) -> Iterator[Block]:
        if not self.accepted:
            return
        yield Heading("Marked as false positives")
        yield Para("People marked these, so they are not counted.", "note")
        yield Table(("Severity", "Place", "Finding", "Reason given", "Marked"), [
            (s.issue.severity.value.capitalize(), _place(s.issue), s.issue.description, s.reason or "No reason given",
             " ".join(x for x in (s.marked_by, s.marked_at[:10]) if x)) for s in self.accepted], (0.11, 0.25, 0.3, 0.2, 0.14), frozenset({1}))

    def _fixed(self) -> Iterator[Block]:
        if not self.fixed:
            return
        yield Heading("Fixed since the earlier scan")
        yield Para("The latest scan looked for these again and did not find them.", "note")
        yield Table(("Severity", "Place", "Finding"), [
            (f.issue.severity.value.capitalize(), _place(f.issue), _first_sentence(f.issue.description, 400))
            for f in sorted(self.fixed, key=lambda f: _rank(f.issue))], (0.12, 0.38, 0.5), frozenset({1}))

    def _structure(self) -> Iterator[Block]:
        yield Heading("Speed and structure")
        yield Para("These are not security findings and are not counted above.", "note")
        review = self.report.design_review
        if review and review.verdict:
            yield Heading("What the AI says about the design", 2)
            yield Para(review.verdict)
        if review and review.incomplete:
            yield Para(f"The code map is incomplete. {review.missed:,} imports of the project's own code could not be followed, so design problems can be missing.")
        if code_map := self.report.code_map:
            yield Heading("Largest folders", 2)
            yield Para(f"{_count(code_map.files, 'file')} with {_count(code_map.links, 'import')} between them and {_count(code_map.circles, 'import circle')}.")
            yield Table(("Folder", "Files", "Lines", "Uses"), [(f.name, f"{f.files:,}", f"{f.lines:,}", ", ".join(f.uses)) for f in
                        sorted(code_map.folders, key=lambda f: -f.lines)[:15]], (0.3, 0.1, 0.12, 0.48), frozenset({0}))
        yield Heading(f"Findings ({len(self.quality):,})", 2)
        if self.quality:
            yield _severity_table([(c.capitalize(), [i for i in self.quality if i.category.value == c]) for c in ("architecture", "performance", "refactoring")])
            # What needs a decision, or is serious. The rest is about single lines.
            wanted = [i for i in self.quality if i.design or i.severity.value in _SERIOUS or self.detail == "all"]
            for n, group in enumerate(_entries(wanted), len(self.entries) + len(self.unconfirmed) + 1):
                yield _finding(n, group, (), set(), self.detail == "all")
            if len(wanted) < len(self.quality):
                yield Para(f"{len(self.quality) - len(wanted):,} more of lower severity are in the report with all findings.", "note")
        else:
            yield Para("None.")
        yield Heading("Load test", 2)
        if not (test := self.load_test):
            yield Para("No load test was run.")
            return
        within = (f"All steps were within the limits, up to {_count(test.steps[-1].users, 'user')}." if test.passed else
                  f"Within the limits up to {_count(test.users_within_limits, 'user')}." if test.users_within_limits else
                  "Not within the limits at any number of users.")
        yield Para(f"{test.started_at[:10]}: {', '.join(test.urls)}, {test.seconds} seconds for each step. Limits: 95% of replies within "
                   f"{test.max_p95_ms:,} ms and at most {test.max_error_percent:g}% errors. {within}")
        yield Table(("Users", "Requests", "Per second", "Median", "95% within", "Errors", "Within limits"), [
            (str(s.users), f"{s.requests:,}", f"{s.per_second:,.1f}", f"{s.p50_ms:,.0f} ms", f"{s.p95_ms:,.0f} ms", f"{s.error_percent:g}%",
             "Yes" if s.within_limits else "No") for s in test.steps], (0.1, 0.15, 0.15, 0.15, 0.15, 0.13, 0.17))
        if test.notes:
            yield Bullets(test.notes)

    def _routes(self) -> Iterator[Block]:
        routes = self.report.routes
        if not routes:
            return
        yield Heading("Web routes and their access checks")
        count = Counter(r.status for r in routes)
        yield Para(f"{_count(len(routes), 'route')}: {count['guarded']:,} with an access check, {count['open']:,} where none was found, "
                   f"{count['unknown']:,} unknown. This was read from the code without running it. It shows that a check is there, and not "
                   "that it is the right one.")

        def checks(r: WebRoute) -> str:
            return ROUTE_STATUS[r.status] + (", meant for everyone" if r.status == "open" and r.public else "") + (
                f": {', '.join(c.name for c in r.checks)}" if r.checks else "")

        shown = [r for r in sorted(routes, key=lambda r: ("open", "unknown", "guarded").index(r.status))
                 if self.detail == "all" or r.status != "guarded"][:_MAX_ROUTES]
        if shown:
            yield Table(("Route", "Place", "Access check"), [(f"{r.method} {r.path}", _place(r), checks(r)) for r in shown],
                        (0.4, 0.33, 0.27), frozenset({0, 1}))
        if len(shown) < len(routes):
            yield Para(f"{len(routes) - len(shown):,} more are in the JSON report.", "note")

    def _how_to_read(self) -> Iterator[Block]:
        yield Heading("How to read this report")
        yield Table(("Words", "Meaning"), [
            ("Matched by a rule or scanner", "A known pattern was found in the code. Patterns can also match code that is safe."),
            ("AI finding, a second AI look agrees", "The AI reported it, and agreed when it was shown the code again. No person has checked it."),
            ("Unconfirmed AI finding", "Only the first AI reading reported it. A second look was not done or could not settle it."),
            ("Disputed by a second AI look", "The AI reported it and then disagreed. It is listed, because the second answer can be wrong too."),
            ("Risk score", "The worst security finding sets the band: 75 and up for critical, 50 for high, 25 for medium. The number of "
             "findings like it sets the place within the band. Unconfirmed findings count too."),
            ("Fixed", "A later scan looked for the same problem and did not find it."),
            ("Not confirmed as fixed", "The later scan did not report it, but could not have shown it or cannot settle it."),
        ], (0.35, 0.65))
        notes = []
        if self.project:
            notes.append("The numbers for the whole project follow each finding over all its scans, like the project list and the history in "
                         "Clarix, at the moment that this report was made. The page with changes in Clarix and the HTML report compare two "
                         "scans only, so their numbers can differ.")
        if self.other:
            notes.append(f"{_count(self.other, 'other finding')} not mapped to {self.chosen.name if self.chosen else 'a framework'} are not in this report.")
        if self.sha256:
            notes.append("The fingerprint under \"What was scanned\" ties this report to the JSON report that it was made from.")
        if notes:
            yield Bullets(notes)


def _severity_table(rows: Sequence[tuple[str, Sequence[Issue]]]) -> Table:
    body = []
    for name, issues in rows:
        count = Counter(i.severity.value for i in issues)
        body.append((name, *(f"{count[s]:,}" for s in _WORST_FIRST), f"{len(issues):,}"))
    return Table(("", *(s.capitalize() for s in _WORST_FIRST), "Total"), body, (0.28, *[0.12] * 6))


def build_document(report: ProjectReport, comparison: Comparison | None = None, framework: str | None = None,
                   detail: Detail = "serious", report_sha256: str = "", load_test: LoadTestResult | None = None,
                   project: lifetime.ProjectState | None = None) -> Document:
    """The arguments are those of `build_audit_report`. With `project`, the totals are those of the whole project.

    `detail` "serious" describes only the critical and high findings.
    """
    r = _Report(report, comparison, framework, detail, report_sha256, load_test, project)
    return Document(f"Code assessment report: {report.repo_name}", report.repo_name, facts(report).generated_at[:10],
                    [*r.first_page(), *r.decision_page(), *r.technical()])
