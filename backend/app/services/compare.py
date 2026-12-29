"""Compares two scans of the same code: what was fixed, what is left, what is new.

A finding that is no longer reported counts as fixed only when the later scan
really looked for it again. When its file was left out, its rule was off or its
scanner did not run, it is "unconfirmed" and still counts as not fixed.
"""
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from difflib import SequenceMatcher
from pathlib import Path

from pydantic import BaseModel, Field

from app.core.models import SEVERITY_ORDER, Issue, ProjectReport, SuppressedFinding
from app.services.ai_review import describe_models
from app.services.external_scanners import SCANNERS
from app.services.file_utils import ADDED_EXTENSIONS, CODE_EXTENSIONS
from app.services.sarif import all_issues
from app.services.weaknesses import WEAKNESSES

_SCANNER_NAMES = {s.id: s.name for s in SCANNERS}


# The start of the reason when the AI says that a finding of its own is fixed.
AI_SAYS_GONE = "The AI looked for this exact problem and did not find it any more."
CONFIRM_FIX = " Confirm the fix by hand."
# The same, when the code did not change. Then it was not fixed, and may never have been a problem.
AI_TAKES_BACK = "The code has not changed, but the AI looked again and no longer sees this problem."


# The start of the reason when two findings turned out to be one.
SAME_PROBLEM = "The AI says that this is the same problem as another open finding in this file"


class ComparedFinding(BaseModel):
    issue: Issue
    reason: str = ""  # why it is in this list, when that needs explaining


class ScanFacts(BaseModel):
    generated_at: str
    commit: str | None = None
    uncommitted: bool = False  # the folder also held changes that are not in the commit
    source_sha256: str | None = None


class Comparison(BaseModel):
    earlier: ScanFacts
    later: ScanFacts
    fixed: list[ComparedFinding] = Field(default_factory=list)
    unconfirmed: list[ComparedFinding] = Field(default_factory=list)
    accepted: list[SuppressedFinding] = Field(default_factory=list)  # marked as false positives since
    remaining: list[ComparedFinding] = Field(default_factory=list)
    new: list[ComparedFinding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def facts(report: ProjectReport) -> ScanFacts:
    return ScanFacts(generated_at=report.generated_at, commit=report.metadata.get("commit"),
                     uncommitted=bool(report.metadata.get("uncommitted_changes")),
                     source_sha256=report.metadata.get("source_sha256"))


def findings(report: ProjectReport) -> list[Issue]:
    """Every finding, without reminders such as "dependencies file found"."""
    return [i for i in all_issues(report) if i.rule_id or i.source == "llm"]


def files_with_findings(report: ProjectReport) -> set[str]:
    return {path_of(i) for i in findings(report)}


def path_of(issue: Issue) -> str:
    return issue.file.replace("\\", "/")


def kind_of(issue: Issue) -> tuple:
    """What the finding is about. Another rule or scanner may report the same kind next time."""
    if issue.source == "llm":
        return ("llm", issue.category.value)
    if issue.weakness == "infrastructure":
        return (issue.rule_id, issue.description)  # the description names the resource
    if issue.weakness and issue.weakness != "vulnerable-dependency":
        return (WEAKNESSES[issue.weakness].merge_as or issue.weakness,)
    return (issue.rule_id,)


def similar_ai_finding(a: Issue, b: Issue) -> bool:
    """The AI words the same finding differently each time."""
    close = a.line is not None and b.line is not None and abs(a.line - b.line) <= 3
    return SequenceMatcher(None, a.description, b.description).ratio() >= (0.4 if close else 0.7)


class Matcher:
    def __init__(self, earlier: list[Issue], later: list[Issue]):
        self.earlier, self.later = earlier, later
        self.pairs: list[tuple[Issue, Issue]] = []

    def pair(self, key: Callable[[Issue], tuple | None], same: Callable[[Issue, Issue], bool] | None = None) -> None:
        """Pair findings with an equal key, in line order. A key of None never matches."""
        waiting: dict[tuple, list[Issue]] = defaultdict(list)
        for issue in sorted(self.later, key=lambda i: i.line or 0):
            if (k := key(issue)) is not None:
                waiting[k].append(issue)
        used, left = set(), []
        for issue in sorted(self.earlier, key=lambda i: i.line or 0):
            k = key(issue)
            candidates = waiting.get(k, []) if k is not None else []
            match = next((c for c in candidates if same is None or same(issue, c)), None)
            if match is None:
                left.append(issue)
            else:
                candidates.remove(match)
                used.add(id(match))
                self.pairs.append((issue, match))
        self.earlier = left
        self.later = [i for i in self.later if id(i) not in used]


def _match(earlier: list[Issue], later: list[Issue], moved_from: set[str], moved_to: set[str]) -> Matcher:
    m = Matcher(earlier, later)
    # The same text on the same kind of finding, wherever it moved in the file.
    m.pair(lambda i: (path_of(i), kind_of(i), i.line_hash) if i.line_hash else None)
    m.pair(lambda i: (path_of(i), kind_of(i), i.description) if i.source == "llm" else None)
    m.pair(lambda i: (path_of(i), kind_of(i)) if i.source == "llm" else None, same=similar_ai_finding)
    # A line that was edited but is still reported.
    m.pair(lambda i: (path_of(i), kind_of(i)) if i.source != "llm" else None)

    # A file that was renamed.
    def renamed(issue: Issue) -> tuple | None:
        return (kind_of(issue), issue.line_hash) if issue.line_hash and path_of(issue) in moved_from | moved_to else None
    m.pair(renamed)
    return m


class Coverage:
    """Answers whether one report could have shown a finding."""

    def __init__(self, report: ProjectReport):
        assert report.coverage
        self.c = report.coverage
        self.files = {fa.file_path.replace("\\", "/"): fa for fa in report.file_analyses}
        self.not_scanned = {f.path: f.reason for f in self.c.files_not_scanned}
        self.partly = {f.path.replace("\\", "/") for f in self.c.files_partly_scanned}
        self.scanners = {s.id: s for s in self.c.scanners}
        self.answers = {(o.file, o.category, o.description): o for o in self.c.ai.old_findings}
        self.lowest = report.metadata.get("severity_threshold", "info")

    def ai_answer(self, issue: Issue) -> str | None:
        """What the AI said when this scan asked about an AI finding that it did not report again. A person has to confirm a fix."""
        answer = self.answers.get((path_of(issue), issue.category, issue.description)) if issue.source == "llm" else None
        if not answer or answer.answer == "present":
            return None
        if answer.answer == "gone":
            return f"{AI_SAYS_GONE} {answer.reason}".strip() + CONFIRM_FIX
        return f"The AI was asked about this exact problem and could not settle it. {answer.reason}".strip()

    def same_problem(self, issue: Issue) -> str:
        """The description of the finding that stands for this AI finding now, when the AI said that both are the same problem."""
        answer = self.answers.get((path_of(issue), issue.category, issue.description)) if issue.source == "llm" else None
        return answer.same_as if answer else ""

    def why_not_checked(self, issue: Issue, rules_before: Mapping[str, str]) -> str | None:
        """The reason that this scan could have missed the finding, or None if it looked for it.

        `rules_before` has the fingerprints of the rules in the scan that reported it, like `ScanCoverage.rules_run`.
        """
        if answer := self.ai_answer(issue):
            return answer
        path = path_of(issue)
        state = self.c.earlier_files.get(path)
        if state == "gone":
            return None
        if path in self.not_scanned:
            return f"The file was not scanned: {self.not_scanned[path]}."
        if state == "left_out":
            return "The file still exists but is left out of this scan, for example by .gitignore."
        if SEVERITY_ORDER.index(issue.severity.value) < SEVERITY_ORDER.index(self.lowest):
            return f"This report only lists findings from {self.lowest} severity up."
        if issue.source == "llm":
            return self._why_ai_missed(path)
        for rule in [issue.rule_id or "", *issue.also_found_by]:
            scanner, _, external = rule.partition(":")
            reason = self._why_scanner_missed(scanner, path) if external else self._why_rule_missed(rule, path, rules_before)
            if reason:
                return reason
        if path not in self.files and state is None:
            return "The file is not in this scan. Check that it was deleted."
        return None

    def _why_rule_missed(self, rule: str, path: str, rules_before: Mapping[str, str]) -> str | None:
        if path in self.partly:
            return "Some rules timed out on this file."
        if not self.c.rules_run:
            return None if self.c.rules_enabled == self.c.rules_total else "Some rules were turned off."
        if rule not in self.c.rules_run:
            return f"Rule {rule} was turned off or did not exist."
        if rules_before.get(rule, self.c.rules_run[rule]) != self.c.rules_run[rule]:
            return f"Rule {rule} was changed between the scans."
        return None

    def _why_scanner_missed(self, scanner: str, path: str) -> str | None:
        name = _SCANNER_NAMES.get(scanner, scanner)
        run = self.scanners.get(scanner)
        if run is None or run.status in ("missing", "failed"):
            return f"{name} did not run."
        if path in run.unread_files or (run.status == "partial" and not run.unread_files):
            return f"{name} could not read this file."
        return None

    def _why_ai_missed(self, path: str) -> str | None:
        fa = self.files.get(path)
        if not fa or fa.ai_status != "reviewed":
            return "This file had no AI review."
        return "The AI did not report this again, which does not prove that it is fixed. Check it by hand."


def why_maybe_not_new(issue: Issue, earlier: ProjectReport, old: Coverage, rules_now: Mapping[str, str]) -> str:
    """Why a finding that the earlier scan does not have can still be older than that scan, if it can."""
    if issue.source == "llm":
        return ""
    if path_of(issue) in old.files or issue.rule_id and ":" in issue.rule_id:
        missed = old.why_not_checked(issue, rules_now)
        if missed and "Check that it was deleted" not in missed:
            return f"It may not be new. In the earlier scan: {missed}"
    elif not _reads(earlier, path_of(issue)):
        return "It may not be new. This file type was not scanned before."
    return ""


def _reads(report: ProjectReport, path: str) -> bool:
    """Whether the Clarix that made this report read files of this type."""
    suffix = Path(path).suffix.lower()
    return not suffix or suffix in report.metadata.get("file_types", CODE_EXTENSIONS - ADDED_EXTENSIONS)


def _settings_notes(earlier: ProjectReport, later: ProjectReport) -> list[str]:
    notes = []
    if earlier.metadata.get("analysis_mode") != later.metadata.get("analysis_mode"):
        notes.append("The two scans used different analysis modes.")
    elif describe_models(earlier.metadata) != describe_models(later.metadata):
        notes.append("The two scans used different AI models.")
    if earlier.metadata.get("rules_version") != later.metadata.get("rules_version"):
        notes.append("Clarix's rules changed between the two scans, so some findings can be new or gone without a change in the code.")
    if earlier.metadata.get("severity_policy") != later.metadata.get("severity_policy"):
        notes.append("Clarix decides the severity of a finding in another way since the earlier scan, so it can differ "
                     "without a change in the code.")
    a, b = (r.metadata.get("framework_editions") or {} for r in (earlier, later))
    for family in a.keys() & b.keys():
        if a[family] != b[family]:
            notes.append(f"The earlier scan used {a[family]}, and the later one {b[family]}, so findings can belong to other controls.")
    a, b = ({s.id: s for s in r.coverage.scanners} if r.coverage else {} for r in (earlier, later))
    for id_ in a.keys() & b.keys():
        if a[id_].version and b[id_].version and a[id_].version != b[id_].version:
            notes.append(f"{b[id_].name} changed from version {a[id_].version} to {b[id_].version}.")
    low = [r.metadata.get("severity_threshold", "low") for r in (earlier, later)]
    if low[0] != low[1]:
        notes.append(f"The reports list findings from different severities up ({low[0]} and {low[1]}).")
    digest = earlier.metadata.get("source_sha256")
    if digest and digest == later.metadata.get("source_sha256"):
        notes.append("The source files are the same in both scans.")
    return sorted(notes)


def _by_severity(items: Iterable[ComparedFinding]) -> list[ComparedFinding]:
    return sorted(items, key=lambda f: (-SEVERITY_ORDER.index(f.issue.severity.value), f.issue.file, f.issue.line or 0))


def compare(earlier: ProjectReport, later: ProjectReport) -> Comparison:
    if not earlier.coverage or not later.coverage:
        raise ValueError("One of these reports was made by a version of Clarix that did not record what it checked. "
                         "Scan again.")
    old, now = Coverage(earlier), Coverage(later)
    m = _match(findings(earlier), findings(later), old.files.keys() - now.files.keys(),
               now.files.keys() - old.files.keys())
    result = Comparison(earlier=facts(earlier), later=facts(later), notes=_settings_notes(earlier, later))
    result.remaining = [
        ComparedFinding(issue=b, reason=f"Moved from {path_of(a)}." if path_of(a) != path_of(b) else "") for a, b in m.pairs
    ]

    # A finding that someone marked as a false positive was not fixed.
    marks = {id(s.issue): s for s in later.coverage.suppressed}
    hidden = _match(m.earlier, [s.issue for s in later.coverage.suppressed], set(), set())
    result.accepted = [marks[id(b)] for _, b in hidden.pairs]

    for issue in hidden.earlier:
        if same := now.same_problem(issue):
            result.remaining.append(ComparedFinding(issue=issue, reason=f"{SAME_PROBLEM}: {same}"))
            continue
        before, after = old.files.get(path_of(issue)), now.files.get(path_of(issue))
        if issue.source == "llm" and not now.ai_answer(issue) and before and after and before.sha256 and before.sha256 == after.sha256:
            result.unconfirmed.append(ComparedFinding(
                issue=issue, reason="The AI did not report this again, but the file has not changed."))
            continue
        reason = now.why_not_checked(issue, old.c.rules_run)
        if reason:
            result.unconfirmed.append(ComparedFinding(issue=issue, reason=reason))
        else:
            gone = now.c.earlier_files.get(path_of(issue)) == "gone"
            why = ["The file was deleted."] if gone else []
            if issue.weakness == "secret":
                why.append("The secret may still be in the git history, so check that it was revoked.")
            result.fixed.append(ComparedFinding(issue=issue, reason=" ".join(why)))

    was_accepted = _match(m.later, [s.issue for s in earlier.coverage.suppressed], set(), set())
    accepted_before = {id(a) for a, _ in was_accepted.pairs}
    for issue in m.later:
        reason = ""
        if id(issue) in accepted_before:
            reason = "It was marked as a false positive in the earlier scan."
        else:
            reason = why_maybe_not_new(issue, earlier, old, now.c.rules_run)
        result.new.append(ComparedFinding(issue=issue, reason=reason))

    for name in ("fixed", "unconfirmed", "remaining", "new"):
        setattr(result, name, _by_severity(getattr(result, name)))
    return result


def load_report(text: str) -> ProjectReport:
    return ProjectReport.model_validate_json(text)
