"""The compliance frameworks that findings are mapped to.

Each edition of a framework is a file in app/data/frameworks. Numbers are
reused between editions, so a reference to a control always tells the edition
where that matters, and a report keeps the editions that it was made with.

In such a file, `refs` is a pattern for the references of the edition. A
finding belongs to a control when one of them starts with the control's
`match`. `findings` lists the references for each class of weakness, or for one
rule, and `replaces` turns references of the edition before into its own.
"""
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from app.core.models import SEVERITY_ORDER, Checklist, ComplianceChecklistItem, Issue, ProjectReport

_FOLDER = Path(__file__).parent.parent / "data" / "frameworks"


@dataclass(frozen=True)
class Control:
    section: str
    title: str
    description: str
    match: str
    not_checked: str = ""  # why no rule can check it

    def concerns(self, ref: str) -> bool:
        return ref.startswith(self.match) and not ref[len(self.match):][:1].isdigit()


@dataclass(frozen=True)
class Framework:
    id: str
    family: str  # the same for every edition; this is what people choose
    edition: str
    current: bool  # whether scans use this edition unless they ask for another
    name: str
    label: str
    about: str
    refs: str
    source: str  # where its publisher announces editions
    checked: str  # when a person last compared this file with the source
    disclaimer: str
    controls: tuple[Control, ...]
    findings: Mapping[str, Sequence[str]]
    upcoming: str = ""  # an edition that is announced but not in force
    ai_only: bool = False  # only for applications that use an AI model
    replaces: Mapping[str, str] = field(default_factory=dict)
    watch: Mapping[str, str] = field(default_factory=dict)  # how app/services/updates.py looks for a newer edition

    @property
    def key(self) -> str:
        """What a person types to choose it."""
        return self.family if self.current else self.id

    def refs_of(self, issue: Issue) -> list[str]:
        refs = issue.compliance_refs or [r for r in (issue.compliance_ref, issue.hipaa_reference) if r]
        return [r for r in refs if re.match(self.refs, r)]

    def refs_for(self, issue: Issue) -> Sequence[str]:
        """The references that the class of the finding, or its rule, has in this edition."""
        return self.findings.get(issue.weakness or "") or self.findings.get(issue.rule_id or "") or ()


def _load() -> dict[str, Framework]:
    loaded = []
    for path in _FOLDER.glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        loaded.append(Framework(**{**data, "controls": tuple(Control(**c) for c in data["controls"])}))
    order = ("hipaa", "pci", "gdpr", "soc2", "owasp", "cis", "owasp-llm", "owasp-agentic")
    loaded.sort(key=lambda f: (not f.current, order.index(f.family) if f.family in order else len(order), f.id))
    return {f.id: f for f in loaded}


FRAMEWORKS = _load()  # by id, the current editions first
CURRENT = {f.family: f for f in FRAMEWORKS.values() if f.current}
KEYS = tuple(f.key for f in FRAMEWORKS.values())
_GENERAL = [f for f in CURRENT.values() if not f.ai_only]
_REPLACED = {old: new for f in CURRENT.values() for old, new in f.replaces.items()}


def get_framework(key: str | None) -> Framework | None:
    if not key:
        return None
    key = key.strip().lower()
    found = CURRENT.get(key) or FRAMEWORKS.get(key)
    if not found:
        raise ValueError(f"Unknown framework: {key}. Choose from: {', '.join(KEYS)}.")
    return found


def in_report(report: ProjectReport, key: str | None) -> Framework | None:
    """The framework in the edition that the report was made with."""
    if not key:
        return None
    key = key.strip().lower()
    for wanted in (lambda c: c.framework == key, lambda c: _family(c.framework) == key):
        if found := next((c for c in report.checklists if wanted(c)), None):
            return of_checklist(found)
    return get_framework(key)


def _family(id_: str) -> str:
    return FRAMEWORKS[id_].family if id_ in FRAMEWORKS else id_.rpartition("-")[0]


def of_checklist(checklist: Checklist) -> Framework:
    """The framework of a checklist, which can be of an edition that this version has no file for."""
    known = FRAMEWORKS.get(checklist.framework) or CURRENT[_family(checklist.framework)]
    return replace(known, id=checklist.framework, name=checklist.name)


def checklist(report: ProjectReport, framework: Framework) -> Checklist:
    if found := next((c for c in report.checklists if c.framework == framework.id), None):
        return found
    raise ValueError(f"This scan did not check {framework.name}. Scan again and choose it.")


def reported(report: ProjectReport, key: str | None) -> list[Framework]:
    """The chosen framework, or all that the scan reported on."""
    chosen = in_report(report, key)
    if not chosen:
        return [of_checklist(c) for c in report.checklists]
    checklist(report, chosen)
    return [chosen]


def to_scan(chosen: Iterable[str], uses_ai: bool) -> list[Framework]:
    """The editions to report on: the current ones, those for AI only when it fits, and what was asked for."""
    asked = {f.id for key in chosen if (f := get_framework(key))}
    return [f for f in FRAMEWORKS.values() if f.id in asked or f.current and (uses_ai or not f.ai_only)]


# --- references --------------------------------------------------------------------


def current_ref(ref: str | None) -> str | None:
    """A reference to an edition that was replaced, such as in a rule that someone wrote, as one to the current edition."""
    for old, new in _REPLACED.items():
        if ref and ref.startswith(old):
            return new + ref[len(old):] if old.endswith(" ") else new
    return ref


def general_refs(issue: Issue) -> list[str]:
    """The references that apply to any application."""
    return [ref for f in _GENERAL for ref in f.refs_for(issue)]


def add_refs(issues: Iterable[Issue], frameworks: Iterable[Framework]) -> None:
    """Add the references of frameworks that not every scan reports on."""
    extra = [f for f in frameworks if f not in _GENERAL]
    for issue in issues:
        issue.compliance_refs = list(dict.fromkeys([*issue.compliance_refs, *(r for f in extra for r in f.refs_for(issue))]))


# --- checklists --------------------------------------------------------------------


def build_checklist(framework: Framework, issues: Iterable[Issue]) -> Checklist:
    """One entry for each control, with the findings that concern it."""
    refs = [(issue, framework.refs_of(issue)) for issue in issues]
    entries = []
    for control in framework.controls:
        relevant = [issue for issue, its_refs in refs if any(map(control.concerns, its_refs))]
        worst = max((i.severity.value for i in relevant), key=SEVERITY_ORDER.index, default=None)
        entries.append(ComplianceChecklistItem(
            framework=framework.name, section=control.section, title=control.title,
            description=control.description, findings_count=len(relevant),
            status="fail" if relevant else "no_findings", worst_severity=worst,
        ))
    return Checklist(framework=framework.id, name=framework.name, label=framework.label,
                     disclaimer=framework.disclaimer, upcoming=framework.upcoming, items=entries)
