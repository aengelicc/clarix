"""The lifetime report as a file: HTML, CSV, JSON or Word.

It is evidence of what scans found and what people decided, so it never says
that a product is compliant. All text from scanned code is escaped.
"""
import csv
import io
import re
from collections.abc import Sequence
from dataclasses import dataclass
from html import escape
from typing import Literal, get_args

from app.core.models import SEVERITY_ORDER
from app.services.audit_report import STYLE
from app.services.history import HistoryError
from app.services.lifetime import Lifetime, LifetimeFinding, ScanInHistory

Format = Literal["html", "csv", "json", "docx"]
FORMATS: tuple[Format, ...] = get_args(Format)
MEDIA_TYPES: dict[str, str] = {
    "html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8", "json": "application/json",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

EVENT_NAMES = {
    "opened": "Found", "unconfirmed": "Not confirmed as fixed", "duplicate": "Merged into another finding", "fixed": "Fixed", "reopened": "Reopened",
    "false_positive": "False positive", "accepted_risk": "Accepted risk", "not_applicable": "Not applicable", "note": "Note",
}
_WORST_FIRST = list(reversed(SEVERITY_ORDER))
_NOTHING = "None in this period."

# One hue from dark to light, because severity is an order.
_CHART = (("critical", "#0e3d7e"), ("high", "#1b64be"), ("medium", "#338ced"), ("low", "#84b9f3"))
_CHART_SCANS = 40
# Word gets slow with very long tables.
_WORD_ROWS = 500


@dataclass
class _Heading:
    text: str


@dataclass
class _Text:
    text: str


@dataclass
class _Table:
    head: Sequence[str]
    rows: Sequence[Sequence[str]]


@dataclass
class _Chart:
    scans: Sequence[ScanInHistory]


_Block = _Heading | _Text | _Table | _Chart


def _when(at: str, commit: str | None = None, label: str | None = None) -> str:
    return ", ".join(x for x in (at[:10], label, commit and f"commit {commit[:10]}") if x)


def _place(item) -> str:
    return f"{item.file}:{item.line}" if item.line else item.file


def _plural(n: int, noun: str) -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def _finding_rows(items: Sequence[LifetimeFinding]) -> list[tuple[str, ...]]:
    return [(f.severity.capitalize(), _place(f), f.description, _when(f.first_seen, f.first_commit), str(f.days_open),
             EVENT_NAMES["unconfirmed"] + f": {f.note}" if f.state == "unconfirmed" else f.note) for f in items]


def _scan_name(s: ScanInHistory) -> str:
    return f"{s.at[:16].replace('T', ' ')}{f', {s.label}' if s.label else ''}"


def _blocks(life: Lifetime) -> list[_Block]:
    s = life.summary
    out: list[_Block] = [
        _Heading("1. Summary"),
        _Table(("", *(x.capitalize() for x in _WORST_FIRST), "Total"),
               [("Open", *(str(s.open_by_severity[x]) for x in _WORST_FIRST), str(s.open))]),
        _Table(("What", "Findings"), [
            ("Found in this period", str(s.found)),
            ("Fixed in this period, and still fixed", str(s.fixed)),
            ("Came back after a fix", str(s.reopened)),
            ("Not confirmed as fixed (part of open)", str(s.unconfirmed)
             + (f", of which {s.unconfirmed_ai} by AI review" if s.unconfirmed_ai else "")),
            ("Accepted risks", str(s.accepted_risk)),
            ("False positives", str(s.false_positive)),
            ("Not applicable", str(s.not_applicable)),
            ("Merged into another finding, not counted above", str(s.duplicate)),
        ]),
        _Text(f"Not counted above: {_plural(s.open_elsewhere, 'open finding')} in tests and documentation, and "
              f"{_plural(s.open_quality, 'open finding')} about speed and structure."),
        _Text("What this report can show. It is evidence of what scans found, what later scans no longer found, and what people "
              "decided. An automated scan cannot prove that there are no other problems, or that a control is met. A finding "
              "counts as fixed only when a later scan really looked for it again, or when a named person confirmed it. The date "
              "of a fix is the date of the scan that showed it, so the change itself can be older."),
    ]
    out += [_Text(f"Not in this report. {x}") for x in life.not_included]
    out.append(_Heading("2. Open findings at each scan"))
    if life.scans:
        out.append(_Chart(life.scans))
        out.append(_Table(
            ("Scan", *(x.capitalize() for x in _WORST_FIRST), "New", "Fixed", "Back", "Checked less than other scans"),
            [(_scan_name(x), *(str(x.open[v]) for v in _WORST_FIRST), str(x.opened), str(x.fixed), str(x.reopened),
              "; ".join(x.checked_less)) for x in life.scans]))
        if any(x.checked_less for x in life.scans):
            out.append(_Text("A scan that checked less than others can miss findings or find them late. A change there does "
                             "not have to be a change in the code."))
    else:
        out.append(_Text("No scans in this period."))
    out.append(_Heading("3. Remediations"))
    out.append(_Table(("Severity", "Place", "Finding", "First seen", "Fixed", "Days open", "How it was proven", "Note"), [
        (f.severity.capitalize(), _place(f), f.description, _when(f.first_seen, f.first_commit), _when(f.fixed_at, f.fixed_commit),
         str(f.days_open), f.proof, " ".join(x for x in (f.note, f"Came back on {f.came_back[:10]}." if f.came_back else "") if x))
        for f in life.remediations]) if life.remediations else _Text(_NOTHING))
    out.append(_Heading("4. Days to fix"))
    out.append(_Table(("Severity", "Fixes", "Median days"), [
        (d.severity.capitalize(), str(d.fixes), f"{d.median_days:g}") for d in life.days_to_fix
    ]) if life.days_to_fix else _Text(_NOTHING))
    finding_head = ("Severity", "Place", "Finding", "First seen", "Days open", "Note")
    out.append(_Heading("5. Came back, and open the longest"))
    out.append(_Text("Came back after a fix:"))
    out.append(_Table(finding_head, _finding_rows(life.reopened)) if life.reopened else _Text(_NOTHING))
    out.append(_Text("Open the longest, up to 20 findings:"))
    out.append(_Table(finding_head, _finding_rows(life.oldest_open)) if life.oldest_open else _Text("Nothing is open."))
    out.append(_Heading("6. Decisions"))
    decided = [
        (EVENT_NAMES[f.decision.event] + (", has run out" if f.expired else ""), f.severity.capitalize(), _place(f), f.description,
         f.decision.reason or "No reason given", f.decision.person or "Not recorded", f.decision.decided_on or f.decision.at[:10],
         f.decision.owner, f.decision.until or "")
        for f in life.decided if f.decision]
    out.append(_Table(("Decision", "Severity", "Place", "Finding", "Reason", "Decided by", "Date", "Owner", "Until"), decided)
               if decided else _Text("Nothing was accepted or set aside."))
    out.append(_Heading("7. What each scan covered"))
    if life.scans:
        out.append(_Table(("Scan", "Code", "Files", "AI review", "Clarix and rules", "Scanners", "Frameworks"), [
            (_scan_name(x), _code(x), f"{x.files_scanned:,} of {x.files_found:,}",
             f"{_plural(x.ai_files, 'file')}, {x.ai_model}" if x.ai_model else "Not used",
             f"{x.clarix_version or 'version not recorded'}, {x.rules_enabled} of {x.rules_total} rules"
             + (f", rule set {x.rules_version}" if x.rules_version else ""),
             ", ".join(f"{v.name} {v.version}".strip() + ("" if v.status == "completed" else f" ({v.status.replace('_', ' ')})")
                       for v in x.scanners) or "None",
             ", ".join(x.frameworks) or "Not recorded") for x in life.scans]))
    else:
        out.append(_Text("No scans in this period."))
    return out


def _code(s: ScanInHistory) -> str:
    if not s.commit:
        return "No commit recorded"
    return f"{s.commit[:10]}{f' on {s.branch}' if s.branch else ''}{', with uncommitted changes' if s.uncommitted else ''}"


# --- HTML ------------------------------------------------------------------------------


def _chart(scans: Sequence[ScanInHistory]) -> str:
    """Stacked columns, one for each scan. The table below it has the same numbers."""
    shown = scans[-_CHART_SCANS:]
    counts = [[s.open[v] + (s.open["info"] if v == "low" else 0) for v, _ in _CHART] for s in shown]
    top = max(1, *(sum(c) for c in counts))
    width, height, left, floor = 960, 230, 44, 190
    step = min(90.0, (width - left) / len(shown))
    bar = min(24.0, step * 0.6)
    every = max(1, -(-len(shown) * 62 // (width - left)))  # labels that fit side by side
    parts = [f"<line x1='{left}' x2='{width}' y1='{y:.1f}' y2='{y:.1f}' stroke='#e2e8f0'/>"
             f"<text x='{left - 6}' y='{y + 4:.1f}' text-anchor='end'>{label:,}</text>"
             for y, label in ((floor, 0), (floor - 160, top))]
    for n, (s, c) in enumerate(zip(shown, counts, strict=True)):
        middle, y = left + step * (n + 0.5), float(floor)
        text = f"{_scan_name(s)}: {sum(c)} open" + "".join(f", {k} {v}" for v, (k, _) in zip(c, _CHART, strict=True) if v)
        text += f". Checked less: {'; '.join(s.checked_less)}" if s.checked_less else ""
        parts.append(f"<g><title>{escape(text)}</title><rect x='{middle - step / 2:.1f}' y='20' width='{step:.1f}' height='170' fill='transparent'/>")
        for value, (_, color) in reversed(list(zip(c, _CHART, strict=True))):
            if value:
                size = 160 * value / top
                y -= size
                parts.append(f"<rect x='{middle - bar / 2:.1f}' y='{y:.1f}' width='{bar:.1f}' height='{max(1.0, size - 2):.1f}' fill='{color}'/>")
        if s.checked_less:
            parts.append(f"<text x='{middle:.1f}' y='{y - 6:.1f}' text-anchor='middle' font-weight='600'>*</text>")
        if n % every == 0:
            name = s.label[:9] if s.label else s.at[5:10]
            parts.append(f"<text x='{middle:.1f}' y='{floor + 18}' text-anchor='middle'>{escape(name)}</text>")
        parts.append("</g>")
    legend = "".join(f"<span style='margin-right:16px'><span style='display:inline-block;width:10px;height:10px;background:{color};"
                     f"margin-right:5px'></span>{'Low and info' if name == 'low' else name.capitalize()}</span>" for name, color in _CHART)
    notes = ("* checked less than other scans, see the table. " if any(s.checked_less for s in shown) else "") + (
        f"The chart shows the last {_CHART_SCANS} of {len(scans)} scans." if len(scans) > len(shown) else "")
    return (f"<p>{legend}</p><svg viewBox='0 0 {width} {height}' width='100%' role='img' aria-label='Open findings at each scan' "
            f"style='font:11px system-ui,sans-serif;fill:#475569'>{''.join(parts)}</svg>"
            + (f"<p class='note'>{notes.strip()}</p>" if notes else ""))


def _html(life: Lifetime) -> str:
    title = f"Lifetime report: {life.project}"
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{escape(title)}</title><style>{STYLE}</style></head><body>",
           f"<h1>{escape(title)}</h1><p>{escape(life.period)}. Made on {escape(life.generated_at[:10])}. Dates are in UTC.</p>"]
    for block in _blocks(life):
        match block:
            case _Heading(text):
                out.append(f"<h2>{escape(text)}</h2>")
            case _Text(text):
                out.append(f"<p>{escape(text)}</p>")
            case _Table(head, rows):
                body = "".join("<tr>" + "".join(
                    f"<td{' style=min-width:150px' if h == 'Place' else ''}>{escape(cell)}</td>" for h, cell in zip(head, row, strict=True)) + "</tr>" for row in rows)
                out.append(f"<table><thead><tr>{''.join(f'<th>{escape(h)}</th>' for h in head)}</tr></thead><tbody>{body}</tbody></table>")
            case _Chart(scans):
                out.append(_chart(scans))
    out.append("</body></html>")
    return "\n".join(out)


# --- CSV ----------------------------------------------------------------------------------


def _cell(value: object) -> str:
    """Text that a spreadsheet does not run as a formula."""
    text = "" if value is None else str(value)
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv(life: Lifetime) -> str:
    """Every finding of the application. `clarix decisions import` reads the same columns."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("file", "line", "rule", "description", "decision", "reason", "decided_by", "date", "owner", "until",
                     "state", "severity", "cwe", "first_seen", "first_commit", "last_seen", "fixed", "fixed_commit", "days_open",
                     "times_reopened", "note", "id"))
    for f in life.findings:
        d = f.decision
        writer.writerow([_cell(x) for x in (
            f.file, f.line, f.rule, f.description, d and d.event, d and d.reason, d and d.person,
            d and (d.decided_on or d.at[:10]), d and d.owner, d and d.until, f.state, f.severity, f.cwe, f.first_seen,
            f.first_commit, f.last_seen, f.fixed_at, f.fixed_commit, f.days_open, f.times_reopened, f.note, f.id)])
    return out.getvalue()


# --- Word -----------------------------------------------------------------------------------


def _docx(life: Lifetime) -> bytes:
    try:
        from docx import Document
        from docx.enum.section import WD_ORIENT
        from docx.shared import Pt
    except ImportError:
        raise HistoryError("Word files need python-docx. Install it with: pip install 'python-docx>=1.1'") from None

    def clean(text: str) -> str:
        return re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "\ufffd", text)

    document = Document()
    section = document.sections[0]
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width, section.page_height = section.page_height, section.page_width
    document.styles["Normal"].font.size = Pt(9)
    document.add_heading(clean(f"Lifetime report: {life.project}"), 0)
    document.add_paragraph(clean(f"{life.period}. Made on {life.generated_at[:10]}. Dates are in UTC."))
    for block in _blocks(life):
        match block:
            case _Heading(text):
                document.add_heading(text, 1)
            case _Text(text):
                document.add_paragraph(clean(text))
            case _Table(head, rows):
                table = document.add_table(rows=1, cols=len(head), style="Light Grid Accent 1")
                for cell, text in zip(table.rows[0].cells, head, strict=True):
                    cell.text = text
                for row in rows[:_WORD_ROWS]:
                    for cell, text in zip(table.add_row().cells, row, strict=True):
                        cell.text = clean(text)
                document.add_paragraph(f"{len(rows) - _WORD_ROWS:,} more are in the HTML and CSV reports."
                                       if len(rows) > _WORD_ROWS else "")
            case _Chart(_):
                pass  # the table that follows has the numbers
    out = io.BytesIO()
    document.save(out)
    return out.getvalue()


def render(life: Lifetime, format_: Format) -> bytes:
    """The report as a file. Raises HistoryError when Word files are not available."""
    if format_ == "docx":
        return _docx(life)
    if format_ == "json":
        return life.model_dump_json(indent=2).encode()
    # Excel only reads a CSV file as UTF-8 when it starts with this mark.
    return ("\ufeff" + _csv(life) if format_ == "csv" else _html(life)).encode("utf-8", errors="replace")
