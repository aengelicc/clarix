"""The PDF and Word reports: what the first page says, and that any scan can be written."""
import re
import sys
from io import BytesIO

import pytest
from docx import Document as read_word
from docx.oxml.ns import qn
from pypdf import PdfReader

from app.core.models import (
    AICoverage,
    AIStep,
    CodeFolder,
    CodeMap,
    Design,
    DesignReview,
    Issue,
    Place,
    ProjectReport,
    RouteCheck,
    ScanCoverage,
    ScannerRun,
    SecondLook,
    SuppressedFinding,
    UncheckedFile,
    WebRoute,
)
from app.services import report_content as rc
from app.services.compare import ComparedFinding, compare
from app.services.frameworks import build_checklist, to_scan
from app.services.lifetime import ProjectState
from app.services.report_charts import Part, bars, score, stacked, whole
from app.services.report_files import write_report
from clarix_cli.cli import main

# Text that tries to be markup, cannot be shown, or does not fit on a line or a page.
HOSTILE = "<img src='file:///etc/passwd'/> & </para> <font color=\"x\"> \x00\x1b \ud800 😀 中文 §→ " + "x" * 3000


def _issue(severity="high", file="app/shop.py", line: int | None = 3, verdict=None, **more) -> Issue:
    look = SecondLook(verdict=verdict, reason="The code shows it.", proof=Place(file=file, line=9)) if verdict else None
    return Issue(**{"category": "security", "severity": severity, "file": file, "line": line, "second_look": look,
                    "description": f"Orders of other customers can be read in {file} at line {line}.",
                    "recommendation": "Check the owner."} | more)


def _rule(severity="high", **more) -> Issue:
    return _issue(severity, **{"source": "clarix", "rule_id": "owasp-008", "weakness": "sql-injection", "cwe": "CWE-89",
                               "description": "SQL built from input.", "compliance_refs": ["A05:2025 — Injection"]} | more)


def _report(*issues: Issue, ai=True, **more) -> ProjectReport:
    coverage = ScanCoverage(files_found=10, files_scanned=9, rules_enabled=5, rules_total=5, notes=["1 source file of 10 was not scanned."],
                            ai=AICoverage(requested=ai, files_reviewed=9))
    report = ProjectReport(repo_name="acme/shop", source_type="local", project_level_issues=list(issues), coverage=coverage,
                           generated_at="2026-03-04T05:06:07+00:00", metadata={"llm_model": "model-a"}, **more)
    report.checklists = [build_checklist(framework, issues) for framework in to_scan([], uses_ai=False)]
    return report


def _everything() -> ProjectReport:
    design = Design(title="Two ways to sign in", why=HOSTILE, steps=["Pick one.", "Remove the other."], present="Two", proposed="One")
    issues = [
        _issue("critical", verdict="confirmed"), _issue("critical", file="app/pay.py", verdict="disputed"),
        _issue("critical", file="project-wide", line=None), _issue("medium", description=HOSTILE, file=f"app/{HOSTILE}.py"),
        *(_rule(line=n) for n in range(1, 40)), _issue("low"), _issue("info"),
        _issue("medium", category="architecture", design=design), _issue("low", category="performance"),
        _issue("high", file="tests/test_a.py", weakness="secret", source="clarix", rule_id="sec-secret-001"),
    ]
    report = _report(*issues, overall_assessment="Not ready.\n\nFix the access checks.", overall_risk_score=81)
    c = report.coverage
    assert c
    c.scanners = [ScannerRun(id="bandit", name="Bandit", status="partial", detail="1 file could not be parsed")]
    c.files_not_scanned = [UncheckedFile(path=HOSTILE, reason=HOSTILE)]
    c.suppressed = [SuppressedFinding(issue=_issue(description=HOSTILE), reason=HOSTILE)]
    c.ai.left_out = {"tests": 3}
    c.ai.steps = [AIStep(id="second-look", name="Second look", wanted=4, done=2)]
    report.code_map = CodeMap(files=9, lines=900, links=12, circles=0, folders=[CodeFolder(name="app", files=9, lines=900, uses={"lib": 2})])
    report.design_review = DesignReview(files=9, judged=True, links=12, verdict="A shop in one program.")
    report.routes = [WebRoute(framework="flask", method="GET", path="/orders", file="app/shop.py", line=3, status="open"),
                     WebRoute(framework="flask", method="GET", path="/me", file="app/shop.py", line=8, status="guarded",
                              checks=[RouteCheck(name="login_required", where="route")])]
    return report


def _pages(content: bytes) -> list[str]:
    return [" ".join(page.extract_text().split()) for page in PdfReader(BytesIO(content)).pages]


def _word(content: bytes) -> str:
    body = read_word(BytesIO(content)).element.body
    return " ".join("".join(t.text or "" for t in p.iter(qn("w:t"))) for p in body.iter(qn("w:p")))


def _text(document: rc.Document) -> str:
    return "\n".join(repr(b) for b in document.blocks)


@pytest.mark.parametrize("detail", rc.DETAILS)
@pytest.mark.parametrize("report", [_everything(), _report(), _report(_issue("low"), ai=False)], ids=["everything", "nothing", "one"])
def test_any_scan_can_be_written(report, detail):
    pages = _pages(write_report("pdf", report, detail=detail))
    word = _word(write_report("docx", report, detail=detail))
    for text in (pages[0], word):
        assert "acme/shop" in text and "March 4, 2026, 05:06 UTC" in text
        assert "What this report cannot tell you" in text


def test_the_first_page_says_the_result_and_how_sure_it_is():
    [page, *_] = _pages(write_report("pdf", _everything()))
    # Tests and documentation are not counted, and the disputed one is not among the most serious.
    assert "3 critical findings are open, and 39 more are rated high." in page
    assert "1 of the 42 critical and high findings is unconfirmed" in page
    for part in ("AI finding, a second AI look agrees: 1", "Matched by a rule or scanner: 39", "Unconfirmed AI finding: 1", "Disputed by a second AI look: 1"):
        assert part in page
    assert "app/pay.py" not in page
    assert "left 1 gap" in page and "not a certificate" in page


def test_the_contents_give_the_right_pages():
    pages = _pages(write_report("pdf", _everything(), detail="all"))
    contents = next(p for p in pages if "Contents" in p)
    for title in ("What was not checked", "Open findings", "How to read this report"):
        number = next(n for n, p in enumerate(pages, 1) if title in p and n > pages.index(contents) + 1)
        assert title in contents
        assert re.search(rf"\b{number}\b", contents)


def test_an_empty_scan_is_not_called_clean():
    text = _text(rc.build_document(_report()))
    assert "The scan reported no open findings. That does not prove that there are no problems." in text


@pytest.mark.parametrize("claim", ["The app is HIPAA compliant.", "It meets all PCI requirements.", "The shop complies with GDPR."])
def test_a_claim_of_compliance_by_the_ai_is_left_out(claim):
    for report in (_report(overall_assessment=f"Good work. {claim}"),):
        text = _text(rc.build_document(report))
        assert claim not in text and "a scan cannot support" in text
    assert "Not ready." in _text(rc.build_document(_report(overall_assessment="Not ready.")))


def test_one_rule_in_many_places_is_one_entry_with_all_places():
    document = rc.build_document(_report(*(_rule(line=n) for n in range(1, 41))), detail="all")
    [finding] = [b for b in document.blocks if isinstance(b, rc.Finding)]
    assert finding.place == "40 places"
    assert dict(finding.extra)["Places"] == "app/shop.py: " + ", ".join(str(n) for n in range(1, 41))
    [short] = [b for b in rc.build_document(_report(*(_rule(line=n) for n in range(1, 41)))).blocks if isinstance(b, rc.Finding)]
    assert "and 15 more in the JSON report" in dict(short.extra)["Places"]


def test_the_short_report_says_what_it_leaves_out():
    report = _report(_issue("high"), _issue("medium", line=4), _issue("low", line=5))
    short, full = rc.build_document(report), rc.build_document(report, detail="all")
    assert [b.severity for b in short.blocks if isinstance(b, rc.Finding)] == ["high"]
    assert [b.severity for b in full.blocks if isinstance(b, rc.Finding)] == ["high", "medium", "low"]
    assert "This report has only the numbers." in _text(short) and "This report has only the numbers." not in _text(full)


def test_a_framework_limits_the_findings():
    report = _report(_rule(), _issue("critical", line=8))
    text = _text(rc.build_document(report, framework="owasp"))
    assert "No critical findings that concern OWASP Top 10:2025, but 1 finding rated high is open." in text
    assert "1 other finding not mapped to OWASP Top 10:2025" in text
    assert "HIPAA Security Rule" not in text
    with pytest.raises(ValueError, match="Unknown framework"):
        write_report("pdf", report, framework="x")


def test_findings_not_confirmed_as_fixed_count_as_open():
    old, new = _report(_issue("high"), _issue("high", file="app/old.py")), _report(_issue("high"), _issue("critical", file="app/new.py"))
    for report in (old, new):
        report.metadata["analysis_mode"] = "per_file"
    document = rc.build_document(new, compare(old, new))
    text = _text(document)
    assert "One more finding from earlier could not be confirmed as fixed" in text and "which makes 3." in text
    numbers = [b.number for b in document.blocks if isinstance(b, rc.Finding)]
    assert numbers == sorted(set(numbers))
    new_ones = [b.place for b in document.blocks if isinstance(b, rc.Finding) and "New" in b.tags]
    assert new_ones == ["app/new.py:3"]
    since = next(b for b in document.blocks if isinstance(b, rc.Picture) and b.title.startswith("Since the scan"))
    assert since.chart.description == "Fixed: 0, New: 1, Still open: 1, Not confirmed as fixed: 1"


def test_earlier_findings_keep_the_severity_and_line_of_the_history():
    def alike(severity, line, advice="", **more):
        return _issue(severity, file="app/old.py", line=line, description="Input is not checked.", recommendation=advice, **more)

    old = _report(alike("medium", 5, "Advice for line 5."), alike("critical", 90, "Advice for line 90.", verdict="confirmed"))
    new = _report()
    kept = [alike("medium", 5), alike("critical", 90), alike("low", 40)]  # the last one is on a line that no report has
    state = ProjectState(open=set(), new=set(), earlier=[ComparedFinding(issue=i) for i in kept], fixed=[], all_fixed=[])
    document = rc.build_document(new, compare(old, new), detail="all", project=state)
    assert "The whole project has 3 open findings, 1 of them critical" in _text(document)
    found = {b.place: (b.severity, b.tags[0], dict(b.extra).get("Fix")) for b in document.blocks if isinstance(b, rc.Finding)}
    assert found == {
        "app/old.py:5": ("medium", "Unconfirmed AI finding", "Advice for line 5."),
        "app/old.py:90": ("critical", "AI finding, a second AI look agrees", "Advice for line 90."),
        "app/old.py:40": ("low", "Unconfirmed AI finding", None),
    }


def test_charts_stay_inside_their_width():
    parts = [Part("Critical", 1, "#8f1d18"), Part("High", 9000, "#cf3f2a"), Part("Low", 0, "#9aa7b8")]
    for chart in (whole(parts, 240), bars(parts, 240), stacked([("a/very/long/folder/name/that/does/not/fit", parts), ("b", [])], 240),
                  score(0, 240), score(100, 240)):
        for shape in chart.shapes:
            assert shape.x >= -1 and shape.x + getattr(shape, "width", 0) <= chart.width + 3


def test_links_from_the_first_page_lead_to_the_finding():
    report = _everything()
    document = rc.build_document(report)
    risks = next(b for b in document.blocks if isinstance(b, rc.Risks))
    described = {b.number: b.place for b in document.blocks if isinstance(b, rc.Finding)}
    assert all(described[r.number] in (r.place, "39 places") for r in risks.items)


def test_word_tables_have_a_width_and_fonts_that_every_computer_has():
    # Quick Look on a Mac shows a serif font in place of one that macOS does not have.
    file = write_report("docx", _everything())
    word = read_word(BytesIO(file))
    for table in word.element.body.iter(qn("w:tbl")):
        width = table.tblPr.find(qn("w:tblW"))
        assert width.get(qn("w:type")) == "dxa"
        assert int(width.get(qn("w:w"))) == pytest.approx(rc.PAGE_WIDTH * 20, abs=5)
        assert sum(int(c.get(qn("w:w"))) for c in table.tblGrid) == pytest.approx(rc.PAGE_WIDTH * 20, abs=5)
    defaults = next(word.styles.element.iter(qn("w:rPrDefault")))
    used = [*defaults.iter(qn("w:rFonts")), *word.element.body.iter(qn("w:rFonts")), word.styles["Normal"].element.rPr.rFonts]
    assert {f.get(qn(f"w:{kind}")) for f in used for kind in ("ascii", "hAnsi", "eastAsia", "cs")} == {"Arial", "Courier New"}


def test_the_command_line_writes_pdf_and_word(tmp_path, capsys):
    source = tmp_path / "scan.json"
    source.write_text(_report(_rule()).model_dump_json(), encoding="utf-8")
    assert main(["audit", str(source), "--format", "pdf"]) == 2
    assert "--output" in capsys.readouterr().err
    for name, start in (("pdf", b"%PDF"), ("docx", b"PK"), ("html", b"<!DOCTYPE")):
        assert main(["audit", str(source), "--format", name, "-o", str(tmp_path / name)]) == 0
        assert (tmp_path / name).read_bytes().startswith(start)


def test_missing_packages_are_explained(monkeypatch):
    monkeypatch.delitem(sys.modules, "app.services.report_pdf", raising=False)
    monkeypatch.setitem(sys.modules, "reportlab", None)
    monkeypatch.setitem(sys.modules, "reportlab.lib.colors", None)
    with pytest.raises(ValueError, match="pip install"):
        write_report("pdf", _report())


@pytest.mark.slow
@pytest.mark.parametrize("name", ["pdf", "docx"])
def test_thousands_of_findings(name):
    issues = [_issue(("high", "medium", "low")[n % 3], file=f"app/part{n % 90}/file{n}.py", line=n) for n in range(3000)]
    assert len(write_report(name, _report(*issues), detail="all")) > 100_000
