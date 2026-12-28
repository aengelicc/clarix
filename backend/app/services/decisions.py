"""Decisions that were made elsewhere, from a CSV file.

A row is matched with exactly one finding or with none. Clarix never guesses: a
row that fits several findings, or none, is reported and not used. The CSV file
of the lifetime report has the same columns, so it can be filled in and read back.
"""
import csv
import io
from datetime import date

from pydantic import BaseModel, Field, ValidationError

from app.services import database, history
from app.services.compare import path_of
from app.services.history import DecisionInput, Finding, HistoryError

COLUMNS = ("file", "line", "rule", "description", "decision", "reason", "decided_by", "date", "owner", "until")
_NEEDED = {"file", "decision", "reason", "decided_by"}


class Row(BaseModel):
    number: int  # of the line in the file
    text: str
    finding_id: str | None = None
    decision: DecisionInput | None = None
    note: str = ""


class DecisionImport(BaseModel):
    matched: list[Row] = Field(default_factory=list)
    known: list[Row] = Field(default_factory=list)  # recorded before
    unmatched: list[Row] = Field(default_factory=list)  # `note` says why


def unquote(value: str | None) -> str:
    """Undo the quote that keeps a spreadsheet from running a cell as a formula, see lifetime_report."""
    value = (value or "").strip()
    return value[1:] if value[:1] == "'" and value[1:2] in ("=", "+", "-", "@") else value


def _day(value: str, column: str) -> date | None:
    try:
        return date.fromisoformat(value[:10]) if value else None
    except ValueError:
        raise HistoryError(f"The {column} is not written like 2026-12-28.") from None


def _find(findings: list[Finding], lines: dict[str, set[int]], row: dict[str, str]) -> Finding:
    file = row["file"].replace("\\", "/").removeprefix("./")
    if not row["rule"] and not row["description"]:
        raise HistoryError("It needs a rule or a description.")
    if row["line"] and not row["line"].isdecimal():
        raise HistoryError("The line is not a number.")

    def fits(f: Finding) -> bool:
        i = f.issue
        return (path_of(i) == file
                and (not row["rule"] or row["rule"] in (i.rule_id, *i.also_found_by))
                and (not row["description"] or " ".join(i.description.split()) == " ".join(row["description"].split()))
                and (not row["line"] or int(row["line"]) in lines.get(f.id, ())))
    found = [f for f in findings if fits(f)]
    # Something that was fixed long ago does not stand in the way of what is there now.
    found = [f for f in found if f.state != "fixed"] or found
    if not found:
        raise HistoryError("No finding matches.")
    if len(found) > 1:
        raise HistoryError(f"{len(found)} findings match. Add the line, rule or description to tell them apart.")
    return found[0]


def read_csv(project_id: str, text: str) -> DecisionImport:
    """Match each row with a finding. Changes nothing. Raises HistoryError when the file cannot be used."""
    reader = csv.DictReader(io.StringIO(text.removeprefix("\ufeff")))
    names = {(n or "").strip().lower(): n for n in reader.fieldnames or []}
    if missing := _NEEDED - names.keys():
        raise HistoryError(f"The file has no column for: {', '.join(sorted(missing))}.")
    history.catch_up(project_id)
    findings = history.read_findings(project_id)
    with database.connect() as db:
        lines: dict[str, set[int]] = {}
        for e in db.execute("SELECT DISTINCT e.finding_id, e.line FROM finding_events e JOIN findings f ON f.id = e.finding_id "
                            "WHERE f.project_id = ? AND e.line IS NOT NULL", (project_id,)):
            lines.setdefault(e["finding_id"], set()).add(e["line"])
        # Also without a date, because a row that has none got the day it was read.
        recorded = {(e["finding_id"], e["event"], e["reason"], e["person"], day) for e in db.execute(
            "SELECT e.* FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.project_id = ? "
            "AND e.person != ''", (project_id,)) for day in (e["decided_on"], None)}
    result = DecisionImport()
    taken: set[str] = set()
    try:
        for raw in reader:
            row = {c: unquote(raw.get(names.get(c, ""))) for c in COLUMNS}
            if not row["decision"]:
                continue  # a finding that nobody decided about
            entry = Row(number=reader.line_num, text=f"{row['file']}{':' if row['line'] else ''}{row['line']}  "
                                                     f"{row['rule'] or row['description']}")
            try:
                finding = _find(findings, lines, row)
                entry.finding_id = finding.id
                entry.decision = DecisionInput.model_validate({
                    "decision": row["decision"].lower().replace(" ", "_").replace("-", "_"), "reason": row["reason"],
                    "person": row["decided_by"], "owner": row["owner"], "until": _day(row["until"], "end date"),
                    "decided_on": _day(row["date"], "date")})
                d = entry.decision
                if (finding.id, d.decision, history.redact(d.reason.strip()), d.person.strip(),
                        d.decided_on.isoformat() if d.decided_on else None) in recorded:
                    result.known.append(entry)
                    continue
                if finding.id in taken and d.decision != "note":
                    raise HistoryError("An earlier row decides about the same finding.")
                history.check_decision(finding, d)
                taken.add(finding.id)
                if d.decision == "false_positive" and finding.issue.rule_id and not finding.issue.line_hash:
                    entry.note = ("Recorded in the history only. Later scans still list it, because Clarix keeps no "
                                  "fingerprint of this line.")
                result.matched.append(entry)
            except ValidationError as e:
                field = str(e.errors()[0]["loc"][0])
                entry.note = ("The decision is not one of false_positive, accepted_risk, not_applicable, fixed, reopened, note."
                              if field == "decision" else f"The {'decided_by' if field == 'person' else field} is empty or too long.")
                result.unmatched.append(entry)
            except HistoryError as e:
                entry.note = str(e)
                result.unmatched.append(entry)
    except csv.Error as e:
        raise HistoryError(f"The file is not a CSV file that Clarix can read: {e}.") from None
    return result


def apply(project_id: str, found: DecisionImport) -> int:
    """Record the rows that matched. Returns how many."""
    done = 0
    for row in list(found.matched):
        assert row.finding_id and row.decision
        try:
            history.decide(project_id, row.finding_id, row.decision)
            done += 1
        except HistoryError as e:
            row.note = str(e)
            found.matched.remove(row)
            found.unmatched.append(row)
    return done
