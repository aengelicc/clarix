"""The final report: one HTML file to hand to an auditor, or to print as PDF.

It states what was scanned, with which tools, what was not checked, and what
became of each finding. It is evidence about one scan, so it never says that a
project is compliant. All text from the scanned code is escaped.
"""
from collections import Counter
from collections.abc import Iterable, Sequence
from html import escape

from app.core.models import (
    SEVERITY_ORDER,
    Category,
    Issue,
    Place,
    ProjectReport,
    ScanCoverage,
    SuppressedFinding,
    WebRoute,
)
from app.services.ai_review import describe_models
from app.services.compare import ComparedFinding, Comparison, facts, findings
from app.services.frameworks import Framework, checklist, in_report, of_checklist
from app.services.load_test import LoadTestResult
from app.services.sarif import CLARIX_VERSION

_STATUS = {
    "fail": "Findings",
    "no_findings": "No findings",
    "incomplete": "Not fully checked",
    "not_checked": "Not checked",
}
_SCANNER_STATUS = {
    "completed": "Ran", "partial": "Ran, some files not read", "failed": "Failed", "missing": "Not installed",
    "not_applicable": "No files for it to check",
}
STYLE = """
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1e293b;max-width:1000px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin-bottom:4px}h2{font-size:19px;margin-top:36px;border-bottom:2px solid #cbd5e1;padding-bottom:4px}
h3{font-size:15px;margin-top:24px}p.note{color:#475569}
table{border-collapse:collapse;width:100%;margin:10px 0}th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{white-space:nowrap}td:first-child{min-width:60px}th{background:#f1f5f9}thead{display:table-header-group}tr{break-inside:avoid}
td.n{text-align:right;white-space:nowrap}code{font:12px ui-monospace,Consolas,monospace}
.critical,.high{color:#b91c1c;font-weight:600}.medium{color:#a16207;font-weight:600}.low,.info{color:#1d4ed8}
.box{border:1px solid #f59e0b;background:#fffbeb;padding:10px 16px;margin:14px 0}
@media print{body{margin:0;max-width:none;font-size:11px}h2{break-after:avoid}}
"""


def _table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """`rows` hold HTML that is already escaped."""
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{''.join(f'<th>{escape(h)}</th>' for h in head)}</tr></thead><tbody>{body}</tbody></table>"


def _list(items: Iterable[str]) -> str:
    return "<ul>" + "".join(f"<li>{escape(i)}</li>" for i in items) + "</ul>"


def _code(place: Place | Issue | WebRoute) -> str:
    return f"<code>{escape(place.file)}{f':{place.line}' if place.line else ''}</code>"


def _place(issue: Issue) -> str:
    return _code(issue)


def _severity(issue: Issue) -> str:
    return f'<span class="{issue.severity.value}">{issue.severity.value.capitalize()}</span>'


def _refs(issue: Issue, frameworks: Sequence[Framework]) -> str:
    return "<br>".join(escape(r) for f in frameworks for r in f.refs_of(issue))


def _finder(issue: Issue) -> str:
    return escape(", ".join([issue.rule_id or "AI review", *issue.also_found_by]))


def _finding_table(items: Sequence[ComparedFinding], frameworks: Sequence[Framework], with_fix: bool) -> str:
    if not items:
        return "<p>None.</p>"
    rows = []
    for item in items:
        i = item.issue
        text = escape(i.description)
        if i.other_places:
            text += "<br>Also: " + ", ".join(_code(p) for p in i.other_places)
        if look := i.second_look:
            text += f"<br>AI second look: <strong>{look.verdict}</strong>. {escape(look.reason)}" + (f" See {_code(look.proof)}." if look.proof else "")
        if item.reason:
            text += f"<br><em>{escape(item.reason)}</em>"
        if with_fix:
            text += f"<br>Fix: {escape(i.recommendation)}"
        rows.append((_severity(i), _place(i), text, _refs(i, frameworks), f"{_finder(i)}<br>{escape(i.cwe or '')}"))
    return _table(("Severity", "Place", "Finding", "Controls", "Found by"), rows)


def _accepted_table(items: Sequence[SuppressedFinding]) -> str:
    return _table(("Severity", "Place", "Finding", "Reason given", "Marked"), [
        (_severity(s.issue), _place(s.issue), escape(s.issue.description), escape(s.reason or "No reason given"),
         escape(" ".join(x for x in (s.marked_by, s.marked_at[:10]) if x)))
        for s in items
    ])


_ROUTE_STATUS = {"guarded": "Has a check", "open": "No check found", "unknown": "Unknown"}
_MAX_ROUTES = 500


def _routes(routes: Sequence[WebRoute]) -> str:
    rows = [(escape(r.method), f"<code>{escape(r.path)}</code>", _code(r),
             _ROUTE_STATUS[r.status] + (", meant for everyone" if r.status == "open" and r.public else ""),
             escape(", ".join(f"{c.name} ({c.where}{'' if c.sure else ', may not always apply'})" for c in r.checks)))
            for r in sorted(routes, key=lambda r: r.status == "guarded")[:_MAX_ROUTES]]
    more = f"<p>{len(routes) - _MAX_ROUTES:,} more are in the JSON report.</p>" if len(routes) > _MAX_ROUTES else ""
    return _table(("Method", "Address", "Place", "Access check", "Checks found"), rows) + more


def _by_severity(issues: Iterable[Issue]) -> list[str]:
    count = Counter(i.severity.value for i in issues)
    return [str(count[s]) for s in reversed(SEVERITY_ORDER)] + [str(sum(count.values()))]


# Findings in tests and documentation that the report lists, possible secrets first.
_MAX_ELSEWHERE = 200


def _is_quality(issue: Issue) -> bool:
    """Speed and structure, which are not security findings and concern no control."""
    return issue.category in (Category.PERFORMANCE, Category.REFACTORING, Category.ARCHITECTURE)


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def _load_test(test: LoadTestResult) -> str:
    verdict = (f"All steps were within the limits, up to {_count(test.steps[-1].users, 'user')}." if test.passed else
               f"Within the limits up to {_count(test.users_within_limits, 'user')}." if test.users_within_limits else
               "Not within the limits at any number of users.")
    rows = [
        (str(s.users), f"{s.requests:,}", f"{s.per_second:,.1f}", f"{s.p50_ms:,.0f} ms", f"{s.p95_ms:,.0f} ms",
         f"{s.error_percent:g}%", "Yes" if s.within_limits else "No") for s in test.steps
    ]
    return (f"<h3>Load test of {escape(test.started_at[:10])}</h3>"
            f"<p>{escape(', '.join(test.urls))}, {test.seconds} seconds for each step. Limits: 95% of replies within "
            f"{test.max_p95_ms:,} ms and at most {test.max_error_percent:g}% errors. {verdict}</p>"
            + _table(("Users", "Requests", "Per second", "Median", "95% within", "Errors", "Within limits"), rows)
            + _list(test.notes))


def _with_design(issue: Issue) -> str:
    if not issue.design:
        return escape(issue.description)
    text = f"<strong>{escape(issue.design.title)}.</strong> {escape(issue.description)}<br>Fix: {escape(issue.recommendation)}"
    if issue.design.proposed:
        text += f"<br>Proposed structure: {escape(issue.design.proposed)}"
    if issue.design.intended:
        text += (f"<br><em>Probably intended. <code>{escape(issue.design.intended_in)}</code> says: "
                 f"{escape(issue.design.intended)}</em>")
    return text


def _quality(issues: list[Issue], load_test: LoadTestResult | None) -> str:
    rows = [
        (_severity(i), _place(i), _with_design(i))
        for i in sorted(issues, key=lambda i: (-SEVERITY_ORDER.index(i.severity.value), i.file, i.line or 0))
    ]
    return ((_table(("Severity", "Place", "Finding"), rows) if rows else "<p>No findings.</p>")
            + (_load_test(load_test) if load_test else "<p>No load test was run.</p>"))


def _gaps(coverage: ScanCoverage, comparison: Comparison | None) -> list[str]:
    out = ["<h2>3. What was not checked</h2>"]
    out.append(_list(coverage.notes) if coverage.notes else "<p>Every source file was checked with every rule.</p>")
    if comparison and comparison.notes:
        out.append("<p>Differences between the two scans:</p>" + _list(comparison.notes))
    missed = [*coverage.source_left_out, *coverage.files_not_scanned, *coverage.files_partly_scanned, *coverage.files_unread, *coverage.ai.files_failed]
    if missed:
        out.append(_table(("File", "Reason"), [(f"<code>{escape(f.path)}</code>", escape(f.reason)) for f in missed]))
    if coverage.ai.left_out:
        names = {"tests": "test", "docs": "documentation", "data": "JSON and XML"}
        kinds = [f"{n:,} {names[kind]} files" for kind, n in coverage.ai.left_out.items()]
        out.append(f"<p>The AI review was about the application code. It left out {', '.join(kinds)}, which the rules and "
                   "scanners did check.</p>")
    left_out = []
    if coverage.excluded_directories:
        left_out.append(f"Folders: {', '.join(coverage.excluded_directories)}.")
    left_out.append(f"{coverage.hidden_files:,} hidden files, {coverage.gitignored_files:,} files in .gitignore and "
                    f"{coverage.unsupported_files:,} files that are not source code.")
    out.append("<p>Left out of Clarix's own rules by design:</p>" + _list(left_out))
    out.append("<p>The scan did not test the security of the running application, the git history, or how the "
               "organization works.</p>")
    return out


def build_audit_report(report: ProjectReport, comparison: Comparison | None = None, framework: str | None = None,
                       report_sha256: str = "", load_test: LoadTestResult | None = None) -> str:
    """`report_sha256` is the hash of the JSON report as saved, so that the two files can be tied together."""
    chosen = in_report(report, framework)
    coverage = report.coverage
    if not coverage:
        raise ValueError("This report was made by a version of Clarix that did not record what it checked. Scan again.")
    if chosen and not checklist(report, chosen):
        raise ValueError(f"This scan did not check {chosen.name}. Scan again and choose it.")
    frameworks = [chosen] if chosen else [of_checklist(c) for c in report.checklists]

    def wanted(issue: Issue) -> bool:
        return bool(chosen.refs_of(issue)) if chosen else not _is_quality(issue)

    def in_app(issue: Issue) -> bool:
        return issue.area == "app"

    def pick(items: Sequence[ComparedFinding]) -> list[ComparedFinding]:
        return [f for f in items if wanted(f.issue) and in_app(f.issue)]

    current = [i for i in findings(report) if wanted(i) and in_app(i)]
    elsewhere = [i for i in findings(report) if wanted(i) and not in_app(i)]
    quality = [i for i in findings(report) if _is_quality(i)]
    other = sum(not wanted(i) and not _is_quality(i) for i in findings(report))
    accepted = [s for s in coverage.suppressed if wanted(s.issue)]
    unconfirmed = pick(comparison.unconfirmed) if comparison else []
    scope = chosen.name if chosen else "All frameworks"
    scan = facts(report)
    out = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Security scan report: {escape(report.repo_name)}</title><style>{STYLE}</style></head><body>",
        f"<h1>Security scan report: {escape(report.repo_name)}</h1><p>{escape(scope)}</p>",
    ]

    # --- result
    out.append("<h2>1. Result</h2>")
    open_count = len(current) + len(unconfirmed)
    out.append(f"<p>The scan reports <strong>{_count(len(current), 'open finding')}</strong>"
               f"{' for this framework' if chosen else ''}. ")
    if comparison:
        out.append(f"Since the scan of {escape(comparison.earlier.generated_at[:10])}, "
                   f"{len(pick(comparison.fixed))} were fixed and {len(pick(comparison.new))} are new. ")
        if unconfirmed:
            out.append(f"Another {len(unconfirmed)} could not be confirmed as fixed and count as open, "
                       f"which makes {open_count}. ")
    if accepted:
        out.append(f"{_count(len(accepted), 'finding')} marked as false positives "
                   "are not counted and are listed below. ")
    if other:
        out.append(f"Left out: {_count(other, 'other finding')} not mapped to this framework. ")
    if elsewhere:
        out.append(f"Tests and documentation hold {_count(len(elsewhere), 'more finding')}, which are not counted as open. ")
    out.append("</p>")
    rows = [("Open in this scan", *_by_severity(current))]
    if comparison:
        rows += [
            ("Not confirmed as fixed", *_by_severity(f.issue for f in unconfirmed)),
            ("New since the earlier scan (part of open)", *_by_severity(f.issue for f in pick(comparison.new))),
            ("Fixed since the earlier scan", *_by_severity(f.issue for f in pick(comparison.fixed))),
        ]
    if elsewhere:
        rows.append(("In tests and documentation (not counted)", *_by_severity(elsewhere)))
    out.append(_table(("", *(s.capitalize() for s in reversed(SEVERITY_ORDER)), "Total"), rows))
    out.append("<div class='box'><strong>What this report can show.</strong> An automated scan can find problems. It "
               "cannot prove that there are none, or that a control is met. \"No findings\" means that every mapped "
               "check ran on every source file and reported nothing. "
               + (escape(chosen.disclaimer) if chosen else "") + "</div>")

    # --- scope
    out.append("<h2>2. What was scanned</h2>")
    details = [("Project", escape(report.repo_name)), ("Scan finished", escape(scan.generated_at))]
    if scan.commit:
        details.append(("Commit", f"<code>{escape(scan.commit)}</code>"
                        + (", with changes that were not committed" if scan.uncommitted else "")))
    if scan.source_sha256:
        details.append(("Fingerprint of the scanned files (SHA-256)", f"<code>{escape(scan.source_sha256)}</code>"))
    if comparison:
        earlier = escape(comparison.earlier.generated_at)
        if comparison.earlier.commit:
            earlier += f", commit <code>{escape(comparison.earlier.commit)}</code>"
        details.append(("Compared with the scan of", earlier))
    details += [
        ("Source files scanned", f"{coverage.files_scanned:,} of {coverage.files_found:,}"),
        ("Clarix", f"{CLARIX_VERSION}, {coverage.rules_enabled} of {coverage.rules_total} rules turned on"),
        ("AI review", f"{coverage.ai.files_reviewed:,} files, with {escape(describe_models(report.metadata))}"
         if coverage.ai.requested else "Not used"),
    ]
    if report_sha256:
        details.append(("Fingerprint of the full JSON report (SHA-256)", f"<code>{escape(report_sha256)}</code>"))
    out.append(_table(("Item", "Value"), details))
    if coverage.scanners:
        out.append(_table(("Scanner", "Version", "Result"), [
            (escape(s.name), escape(s.version or "Not reported"), escape(_SCANNER_STATUS[s.status])
             + (f": {escape(s.detail)}" if s.detail else "")) for s in coverage.scanners
        ]))

    out += _gaps(coverage, comparison)

    # --- controls
    out.append("<h2>4. Controls</h2>")
    for used in report.checklists:
        if chosen and used.framework != chosen.id:
            continue
        out.append(f"<h3>{escape(used.name)}</h3>")
        if used.upcoming:
            out.append(f"<p class='note'>{escape(used.upcoming)}</p>")
        out.append(_table(("Control", "Title", "Result", "Findings", "Worst"), [
            (escape(c.section), escape(c.title), _STATUS.get(c.status, "Not checked") + (f". {escape(c.reason)}" if c.reason else ""),
             str(c.findings_count), escape((c.worst_severity or "").capitalize())) for c in used.items
        ]))

    # --- findings
    out.append("<h2>5. Open findings</h2>")
    if comparison:
        out.append("<h3>Not confirmed as fixed</h3><p class='note'>No longer reported, but this scan could not have "
                   "shown them or cannot settle it.</p>")
        out.append(_finding_table(unconfirmed, frameworks, with_fix=True))
        out.append("<h3>New since the earlier scan</h3>" + _finding_table(pick(comparison.new), frameworks, with_fix=True))
        out.append("<h3>Still open</h3>" + _finding_table(pick(comparison.remaining), frameworks, with_fix=True))
    else:
        current.sort(key=lambda i: (-SEVERITY_ORDER.index(i.severity.value), i.file, i.line or 0))
        out.append(_finding_table([ComparedFinding(issue=i) for i in current], frameworks, with_fix=True))
    if elsewhere:
        out.append("<h3>In tests and documentation, not counted as open</h3><p class='note'>This code does not run in the "
                   "application. A real password or key in it is still exposed, so check those.</p>")
        elsewhere.sort(key=lambda i: (i.weakness != "secret", -SEVERITY_ORDER.index(i.severity.value), i.file, i.line or 0))
        shown = [ComparedFinding(issue=i) for i in elsewhere[:_MAX_ELSEWHERE]]
        out.append(_finding_table(shown, frameworks, with_fix=False))
        if len(elsewhere) > _MAX_ELSEWHERE:
            out.append(f"<p>{len(elsewhere) - _MAX_ELSEWHERE:,} more are in the JSON report.</p>")
    out.append("<h2>6. Marked as false positives</h2>")
    out.append(_accepted_table(accepted) if accepted else "<p>None.</p>")
    if comparison:
        out.append("<h2>7. Fixed since the earlier scan</h2><p class='note'>The later scan looked for these again "
                   "and did not find them.</p>")
        out.append(_finding_table(pick(comparison.fixed), frameworks, with_fix=False))
    out.append(f"<h2>{8 if comparison else 7}. Speed and structure</h2><p class='note'>These are not security "
               "findings and are not counted above.</p>")
    out.append(_quality(quality, load_test))
    if report.routes:
        out.append(f"<h2>{9 if comparison else 8}. Web routes and their access checks</h2><p class='note'>Read from the code of FastAPI, "
                   "Flask, Django and Express applications, without running it. It shows that a check is there, and not that it is "
                   "the right one.</p>" + _routes(report.routes))
    out.append("</body></html>")
    return "\n".join(out)
