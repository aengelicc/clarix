"""The editions of the compliance frameworks, and reports that were made with older ones."""
import json
import re

import pytest

from app.core.config import settings
from app.core.models import Category, Issue, ProjectReport, SecurityRuleCreate, SecurityRuleUpdate, Severity
from app.services import rules_store
from app.services.audit_report import build_audit_report
from app.services.compare import compare, load_report
from app.services.fix_plan import build_plan, plan_markdown
from app.services.frameworks import CURRENT, FRAMEWORKS, build_checklist, current_ref, get_framework, in_report
from app.services.report_content import build_document
from app.services.weaknesses import WEAKNESSES, classify
from clarix_cli.cli import main
from tests.test_performance import _scan, _write
from tests.test_scans import client  # noqa: F401

# The CWE numbers that OWASP lists for each category of 2025, as far as Clarix looks for them.
OWASP_2025 = {
    "A01": {22, 352, 601, 639, 862, 918}, "A02": {16, 489, 611, 614, 942}, "A03": {1395}, "A04": {319, 327, 330},
    "A05": {78, 79, 89, 95}, "A07": {287, 295, 798, 1392}, "A08": {494, 502, 829}, "A09": {532, 778}, "A10": {390},
}


@pytest.fixture(autouse=True)
def _alone(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))
    monkeypatch.setattr(settings, "scanners", "none")


def _issue(**kwargs):
    return Issue(category=Category.SECURITY, severity=Severity.HIGH, file="a.py", line=1, description="d", recommendation="r", **kwargs)


@pytest.mark.parametrize("framework", FRAMEWORKS.values(), ids=lambda f: f.id)
def test_the_files_fit_together(framework):
    rules = {r.id: r for r in rules_store.get_all_rules()}
    assert set(framework.findings) <= WEAKNESSES.keys() | rules.keys()
    refs = {ref for refs in framework.findings.values() for ref in refs}
    if framework.current:
        refs |= {r.compliance_ref for r in rules.values() if r.scanner == framework.family}
    for ref in refs:
        assert re.match(framework.refs, ref) and any(c.concerns(ref) for c in framework.controls), ref
        assert not any(re.match(f.refs, ref) for f in FRAMEWORKS.values() if f != framework), ref
    for r in rules.values():
        assert not r.compliance_ref or r.compliance_ref not in r.description  # an older edition may be shown
    for control in framework.controls:  # each has a check, or a reason why not
        assert any(map(control.concerns, refs)) != bool(control.not_checked), control.section


def test_there_is_one_current_edition_of_each():
    assert sorted(CURRENT) == sorted({f.family for f in FRAMEWORKS.values()})
    assert get_framework("OWASP").edition == "2025" and get_framework("owasp-2021").edition == "2021"
    with pytest.raises(ValueError, match="Choose from"):
        get_framework("nist")


def test_owasp_2025_follows_the_list_of_weaknesses_that_owasp_publishes():
    by_cwe = {cwe: category for category, cwes in OWASP_2025.items() for cwe in cwes}
    for name, refs in CURRENT["owasp"].findings.items():
        if (cwe := WEAKNESSES[name].cwe) in by_cwe:
            assert refs[0].startswith(by_cwe[cwe]), name


def test_a_rule_with_a_reference_to_an_older_edition_still_counts():
    assert current_ref("A03:2021 — Injection") == "A05:2025 — Injection"
    assert current_ref("CIS v8 4.1 (IG1)") == "CIS v8.1 4.1 (IG1)"
    assert current_ref(None) is None
    issue = classify(_issue(rule_id="mine", compliance_ref="A10:2021 — SSRF"))
    assert issue.compliance_refs == [issue.compliance_ref] == ["A01:2025 — Broken Access Control"]
    [failed] = [i for i in build_checklist(CURRENT["owasp"], [issue]).items if i.status == "fail"]
    assert (failed.section, failed.findings_count) == ("A01:2025", 1)


def test_similar_control_numbers_are_kept_apart():
    refs = ["PCI-DSS Req 10.2 — Audit Logging", "CIS v8.1 16.10 (IG2)"]
    found = [i.section for f in ("pci", "cis") for i in build_checklist(CURRENT[f], [_issue(compliance_refs=refs)]).items if i.status == "fail"]
    assert found == ["Req 10", "16.x"]


VULNERABLE = {"app.py": "import pickle\nx = pickle.loads(request.body)\nr = requests.get(request.args['url'])\n"}


def test_an_older_edition_only_when_asked_for(tmp_path, capsys):
    _write(tmp_path, VULNERABLE)
    report = _scan(tmp_path)
    assert [c.framework for c in report.checklists] == ["hipaa-2013", "pci-4.0.1", "gdpr-2016", "soc2-2017", "owasp-2025", "cis-8.1"]
    assert ":2021" not in report.model_dump_json()
    with pytest.raises(ValueError, match="did not check OWASP Top 10:2021"):
        build_audit_report(report, framework="owasp-2021")

    both = _scan(tmp_path, frameworks=["owasp-2021"])
    failed = {i.section for c in both.checklists for i in c.items if i.status == "fail"}
    assert {"A01:2025", "A08:2025", "A08:2021", "A10:2021"} <= failed
    page = build_audit_report(both, framework="owasp-2021")
    assert "OWASP Top 10:2021" in page and "A10:2021" in page and "A01:2025" not in page

    out = tmp_path / "r.json"
    main(["scan", str(tmp_path), "--scanners", "none", "--framework", "owasp-2021", "--format", "json", "-o", str(out)])
    assert {c["framework"] for c in json.loads(out.read_text())["checklists"]} >= {"owasp-2021", "owasp-2025"}
    assert main(["frameworks"]) == 0
    assert "OWASP Top 10 for LLM Applications 2026 (only for" in capsys.readouterr().out


def test_every_control_that_was_not_checked_says_why(tmp_path):
    _write(tmp_path, VULNERABLE)
    items = [i for c in _scan(tmp_path, frameworks=["owasp-llm"]).checklists for i in c.items]
    assert any(i.status == "not_checked" for i in items)
    assert all(bool(i.reason) == (i.status == "not_checked") for i in items)


# --- reports from before editions ---------------------------------------------------


def _old_report(tmp_path) -> str:
    """As saved by a version of Clarix that had six fixed checklists."""
    _write(tmp_path, VULNERABLE)
    data = json.loads(_scan(tmp_path).model_dump_json())
    del data["checklists"], data["ai_libraries"]
    item = {"description": "", "findings_count": 1, "status": "fail", "worst_severity": "high"}
    data |= {
        "owasp_checklist": [{**item, "framework": "OWASP Top 10 (2021)", "section": "A08:2021", "title": "Software and Data Integrity Failures"}],
        "cis_checklist": [{**item, "framework": "CIS Controls v8", "section": "16.x", "title": "Application Software Security"}],
        "pci_checklist": [], "hipaa_checklist": [],
    }
    for issue in [i for fa in data["file_analyses"] for i in fa["issues"]] + data["security_findings"]:
        issue["compliance_ref"] = None
        issue["compliance_refs"] = ["A08:2021 — Software and Data Integrity Failures", "CIS v8 16.10 (IG2)"]
    data["metadata"]["framework_editions"] = {"owasp": "OWASP Top 10 (2021)", "cis": "CIS Controls v8"}
    return json.dumps(data)


def test_an_older_report_keeps_its_editions(tmp_path):
    old = load_report(_old_report(tmp_path))
    assert [(c.framework, c.name) for c in old.checklists] == [("owasp-2021", "OWASP Top 10 (2021)"), ("cis-8", "CIS Controls v8")]
    assert in_report(old, "owasp").id == "owasp-2021"
    page = build_audit_report(old, framework="owasp")
    assert "OWASP Top 10 (2021)" in page and "A08:2021" in page and "2025" not in page
    text = repr(build_document(old, framework="owasp").blocks)
    assert "OWASP Top 10 (2021)" in text and "A08:2021" in text and "2025" not in text
    page = build_audit_report(old, framework="cis")
    assert "CIS Controls v8<" in page and "CIS v8 16.10" in page and "v8.1" not in page
    plan = build_plan(old, "owasp")
    assert plan.findings and plan.framework_name == "OWASP Top 10 (2021)" and "Scope: OWASP Top 10 (2021)" in plan_markdown(plan)
    again = ProjectReport.model_validate_json(old.model_dump_json())
    assert again.checklists == old.checklists


def test_a_comparison_tells_that_the_edition_changed(tmp_path):
    old, new = load_report(_old_report(tmp_path)), _scan(tmp_path)
    result = compare(old, new)
    assert not result.new and not result.fixed  # another number is not another finding
    assert "The earlier scan used OWASP Top 10 (2021), and the later one OWASP Top 10:2025, so findings can belong to other controls." in result.notes


# --- choosing ---------------------------------------------------------------------------


def test_the_app_can_list_them(client):  # noqa: F811
    listed = client.get("/api/frameworks").json()
    assert [f["key"] for f in listed] == ["hipaa", "pci", "gdpr", "soc2", "owasp", "cis", "owasp-llm", "owasp-agentic", "owasp-2021"]
    assert all(f["source"].startswith("https://") and f["checked"] >= "2026-12-29" for f in listed)


def test_a_custom_rule_can_name_a_control(tmp_path):
    rules_store.add_rule(SecurityRuleCreate(name="n", pattern="legacy_call", severity=Severity.HIGH, description="d", recommendation="r",
                                            scanner="owasp", compliance_ref="A04:2021 — Insecure Design"))
    _write(tmp_path, {"a.py": "legacy_call()\n"})
    [owasp] = [c for c in _scan(tmp_path).checklists if c.framework == "owasp-2025"]
    assert [i.section for i in owasp.items if i.status == "fail"] == ["A06:2025"]


def test_a_changed_rule_keeps_its_control(tmp_path):
    rules_store.update_rule("owasp-025", SecurityRuleUpdate(severity=Severity.LOW))
    _write(tmp_path, VULNERABLE)
    assert any("A01:2025 — Broken Access Control" in i.compliance_refs for i in _scan(tmp_path).security_findings)
