"""Plan, rescan and audit: a finding is only called fixed when the later scan proves it."""
import json
import re
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.models import AnalyzeRequest, Category, Issue, ProjectReport, ScannerRun, SecurityRuleUpdate, Severity
from app.main import app
from app.services import fp_store, rules_store, scans
from app.services.analyzer import CodeAnalyzer
from app.services.audit_report import build_audit_report
from app.services.compare import compare, files_with_findings
from app.services.file_utils import discover_files
from app.services.fix_plan import add_ai_steps, build_plan, plan_markdown
from clarix_cli.cli import main
from tests.test_coverage import StubLLM
from tests.test_scans import _until

EVAL = "result = eval(data)\n"
SQL = 'cursor.execute("SELECT * FROM t WHERE id = " + user_id)\n'
SECRET = 'KEY = "AKIAQ3EGRZ7PLM5TBNXA"\n'


@pytest.fixture(autouse=True)
def _files(tmp_path_factory, monkeypatch):
    folder = tmp_path_factory.mktemp("state")
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(folder / "marks.json"))
    monkeypatch.setattr(settings, "scanners", "none")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n")
    return root


def _scan(root, baseline=None, llm=None, mode="static", **kwargs):
    found = discover_files(str(root), max_file_size_kb=5120, **kwargs)
    return CodeAnalyzer(llm).analyze_repo(
        str(root), found.files, "repo", "local", mode=mode, discovery=found,
        earlier_files=files_with_findings(baseline) if baseline else (),
    )


def _kinds(items):
    return [(f.issue.file, f.issue.weakness or f.issue.rule_id) for f in items]


# --- comparing two scans ---------------------------------------------------------


def test_moved_fixed_and_new_findings(repo):
    (repo / "a.py").write_text(EVAL + SQL)
    before = _scan(repo)
    (repo / "a.py").write_text("# one\n# two\n" + SQL)
    (repo / "b.py").write_text(EVAL)
    result = compare(before, _scan(repo, before))
    assert ("a.py", "code-injection") in _kinds(result.fixed)
    assert ("a.py", "sql-injection") in _kinds(result.remaining)
    assert ("b.py", "code-injection") in _kinds(result.new)
    assert not result.unconfirmed


def test_the_fixed_one_of_several_is_recognised_by_its_text(repo):
    (repo / "a.py").write_text("a = eval(one)\nb = eval(two)\nc = eval(three)\n")
    before = _scan(repo)
    (repo / "a.py").write_text("a = eval(one)\nb = int(two)\nc = eval(three)\n")
    [fixed] = compare(before, _scan(repo, before)).fixed
    assert fixed.issue.line == 2


def test_an_edited_line_that_is_still_reported_is_not_fixed(repo):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    (repo / "a.py").write_text("result = eval(other)\n")
    result = compare(before, _scan(repo, before))
    assert not result.fixed and not result.new and result.remaining


def test_a_renamed_file_is_not_fixed(repo):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    (repo / "a.py").rename(repo / "b.py")
    result = compare(before, _scan(repo, before))
    assert not result.fixed and not result.new
    assert result.remaining[0].reason == "Moved from a.py."


def test_a_deleted_file_is_fixed_but_an_ignored_one_is_not(repo):
    (repo / "a.py").write_text(EVAL)
    (repo / "b.py").write_text(EVAL)
    before = _scan(repo)
    (repo / "a.py").unlink()
    (repo / ".gitignore").write_text("b.py\n")
    result = compare(before, _scan(repo, before))
    assert {f.issue.file for f in result.fixed} == {"a.py"}
    assert {f.issue.file for f in result.unconfirmed} == {"b.py"}
    assert "left out of this scan" in result.unconfirmed[0].reason
    # Without knowing the earlier scan, a missing file proves nothing.
    assert not compare(before, _scan(repo)).fixed


def test_excluding_a_file_does_not_fix_it(repo):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    result = compare(before, _scan(repo, before, exclude=["a.py"]))
    assert not result.fixed
    assert "Excluded by the person" in result.unconfirmed[0].reason


@pytest.mark.parametrize("update, reason", [
    (SecurityRuleUpdate(enabled=False), "was turned off"),
    (SecurityRuleUpdate(pattern="never matches this"), "was changed between the scans"),
])
def test_changing_a_rule_does_not_fix_anything(repo, update, reason):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    for issue in before.file_analyses[0].issues:
        for rule in [issue.rule_id, *issue.also_found_by]:
            rules_store.update_rule(rule, update)
    result = compare(before, _scan(repo, before))
    assert not result.fixed
    assert reason in result.unconfirmed[0].reason


def test_a_scanner_that_did_not_run_does_not_fix_its_findings(repo):
    before, after = _scan(repo), _scan(repo)
    before.project_level_issues.append(Issue(
        category=Category.SECURITY, severity=Severity.HIGH, file="ok.py", line=1, description="d",
        recommendation="r", source="bandit", rule_id="bandit:B1"))
    before.coverage.scanners = [ScannerRun(id="bandit", name="Bandit", status="completed")]
    for status in ("missing", "failed"):
        after.coverage.scanners = [ScannerRun(id="bandit", name="Bandit", status=status)]
        assert compare(before, after).unconfirmed[0].reason == "Bandit did not run."
    after.coverage.scanners = [ScannerRun(id="bandit", name="Bandit", status="partial", unread_files=["ok.py"])]
    assert compare(before, after).unconfirmed[0].reason == "Bandit could not read this file."
    after.coverage.scanners = [ScannerRun(id="bandit", name="Bandit", status="partial", unread_files=["other.py"])]
    assert len(compare(before, after).fixed) == 1
    # The other way round, the finding is new to the report but perhaps not to the code.
    [new] = compare(after.model_copy(update={"coverage": after.coverage.model_copy(update={"scanners": []})}),
                    before).new
    assert new.reason == "It may not be new. In the earlier scan: Bandit did not run."


def test_a_false_positive_mark_is_not_a_fix(repo):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    [issue] = [i for fa in before.file_analyses for i in fa.issues]
    fp_store.add_mark("a.py", reason="Only constants reach this", rule_id=issue.rule_id)
    after = _scan(repo, before)
    result = compare(before, after)
    assert not result.fixed and not result.unconfirmed
    assert result.accepted[0].reason == "Only constants reach this"
    assert "Only constants reach this" in build_audit_report(after, result)


def test_an_ai_finding_is_never_called_fixed_because_the_ai_was_silent(repo):
    finding = {"category": "bug", "severity": "high", "line": 1, "description": "Division by zero", "recommendation": "r"}
    llm = StubLLM(reply=lambda path: {"issues": [finding], "summary": ""})
    before = _scan(repo, llm=llm, mode="per_file")
    reworded = {**finding, "line": 2, "description": "Possible division by zero here"}
    same = _scan(repo, before, llm=StubLLM(reply=lambda path: {"issues": [reworded], "summary": ""}), mode="per_file")
    assert len(compare(before, same).remaining) == 1
    silent = _scan(repo, before, llm=StubLLM(), mode="per_file")
    assert "file has not changed" in compare(before, silent).unconfirmed[0].reason
    (repo / "ok.py").write_text("x = 2\n")
    silent = _scan(repo, before, llm=StubLLM(), mode="per_file")
    assert "does not prove" in compare(before, silent).unconfirmed[0].reason
    assert "no AI review" in compare(before, _scan(repo, before)).unconfirmed[0].reason


def test_a_removed_secret_still_has_to_be_revoked(repo):
    (repo / "a.py").write_text(SECRET)
    before = _scan(repo)
    (repo / "a.py").write_text("x = 1\n")
    assert "check that it was revoked" in compare(before, _scan(repo, before)).fixed[0].reason


def test_reports_carry_no_trace_of_a_secret(repo):
    (repo / "a.py").write_text(SECRET + "eval(x); " + SECRET)
    report = _scan(repo)
    text = report.model_dump_json()
    assert "AKIAQ3EGRZ7PLM5TBNXA" not in text
    assert all(i.line_hash is None for fa in report.file_analyses for i in fa.issues)


# --- the fix plan -------------------------------------------------------------------


class Planner:
    model = "stub"

    def __init__(self, reply=None):
        self.asked = []
        self.reply = reply or (lambda ids: {
            "summary": "Start with T1.",
            "tasks": [{"id": i, "steps": [f"Do {i}"], "verify": "Test it", "effort": "small", "doubt": ""} for i in ids],
        })

    def plan_fixes(self, tasks, frameworks=None):
        self.asked.append(tasks)
        return self.reply(re.findall(r"^\[(T\d+)\]", tasks, re.M))


def test_many_findings_become_few_tasks_and_one_small_request(repo):
    for i in range(200):
        (repo / f"m{i}.py").write_text(EVAL + SQL)
    report = _scan(repo)
    plan = build_plan(report)
    assert plan.findings >= 400
    assert plan.ai.requests == 1
    assert plan.ai.input_tokens < 2000
    planner = Planner()
    add_ai_steps(plan, report, planner)
    assert len(planner.asked) == 1
    assert plan.ai.status == "completed"
    assert plan.summary == "Start with T1."
    assert all(t.planned_by_ai and t.steps == [f"Do {t.id}"] for t in plan.tasks)
    assert sum(len(t.locations) for t in plan.tasks) == plan.findings


def test_a_framework_narrows_the_plan(repo):
    (repo / "a.py").write_text(EVAL + SQL + "except_ = 1\ntry:\n    pass\nexcept Exception:\n    pass\n")
    report = _scan(repo)
    plan = build_plan(report, "hipaa")
    assert 0 < plan.findings < build_plan(report).findings
    assert plan.findings_outside_framework
    assert all(r.startswith("§164") for t in plan.tasks for r in t.compliance_refs)
    with pytest.raises(ValueError):
        build_plan(report, "nope")


def test_bad_ai_replies_leave_the_built_in_advice(repo, monkeypatch):
    monkeypatch.setattr(settings, "plan_tasks_per_request", 1)
    (repo / "a.py").write_text(EVAL + SQL)
    report = _scan(repo)
    builtin = [t.steps for t in build_plan(report).tasks]
    assert len(builtin) >= 2
    for reply in (lambda ids: None, lambda ids: {"tasks": "x"}, lambda ids: {"tasks": [{"id": "T99", "steps": ["x"]}, 3]},
                  lambda ids: {"tasks": [{"id": ids[0], "steps": "text"}]}):
        plan = add_ai_steps(build_plan(report), report, Planner(reply))
        assert plan.ai.status == "failed" and plan.ai.error
        assert [t.steps for t in plan.tasks] == builtin

    def second_fails(ids):
        if ids != ["T1"]:
            raise RuntimeError("sk-ant-secret")
        return {"tasks": [{"id": "T1", "steps": ["Do it"], "effort": "huge"}]}
    plan = add_ai_steps(build_plan(report), report, Planner(second_fails))
    assert plan.ai.status == "partial"
    assert "sk-ant" not in plan.model_dump_json()
    assert plan.tasks[0].effort is None


def test_a_wrong_key_is_only_tried_once(repo, monkeypatch):
    monkeypatch.setattr(settings, "plan_tasks_per_request", 1)
    (repo / "a.py").write_text(EVAL + SQL)
    report = _scan(repo)
    planner = Planner(lambda ids: None)
    add_ai_steps(build_plan(report), report, planner)
    assert len(planner.asked) == 1


def test_the_number_of_requests_is_capped(repo, monkeypatch):
    monkeypatch.setattr(settings, "plan_tasks_per_request", 1)
    monkeypatch.setattr(settings, "plan_max_requests", 1)
    (repo / "a.py").write_text(EVAL + SQL)
    report = _scan(repo)
    planner = Planner()
    plan = add_ai_steps(build_plan(report), report, planner)
    assert len(planner.asked) == 1
    assert plan.ai.status == "partial"
    assert "built-in advice" in plan_markdown(plan) and "written by AI" in plan_markdown(plan)


# --- the audit report ------------------------------------------------------------------


def test_the_audit_report_escapes_code_and_states_the_gaps(repo):
    (repo / "a.py").write_text(EVAL)
    report = _scan(repo, exclude=["ok.py"])
    issue = report.file_analyses[0].issues[0]
    issue.description = "<script>alert(1)</script>"
    issue.file = 'x"><img src=x>.py'
    page = build_audit_report(report, None, "hipaa", "abc123")
    assert "<script" not in page and "<img" not in page
    assert "Excluded by the person who ran the scan" in page
    assert "abc123" in page
    assert "HIPAA Security Rule" in page and "PCI-DSS" not in page
    assert "compliant" not in page.lower()


def test_an_unconfirmed_fix_counts_as_open_in_the_audit_report(repo):
    (repo / "a.py").write_text(EVAL)
    before = _scan(repo)
    after = _scan(repo, before, exclude=["a.py"])
    page = build_audit_report(after, compare(before, after))
    assert "could not be confirmed as fixed and count as open, which makes 1" in page


# --- the server --------------------------------------------------------------------------


@pytest.fixture
def client(monkeypatch):
    for name in ("api_secret_token", "allowed_local_paths", "anthropic_api_key", "openai_api_key"):
        monkeypatch.setattr(settings, name, None)
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))


def _wait(scan_id):
    _until(lambda: scan_id not in scans._jobs)
    assert scans.get(scan_id).status == "completed"
    return scan_id


def test_plan_fix_rescan_and_report(client, repo, monkeypatch):
    (repo / "a.py").write_text(EVAL + SQL)
    (repo / "b.py").write_text(EVAL)
    body = {"source": str(repo), "analysis_mode": "static"}
    first = _wait(client.post("/api/scans", json=body).json()["id"])
    assert client.get(f"/api/scans/{first}/comparison").json() is None

    free = client.get(f"/api/scans/{first}/plan").json()
    assert free["ai"]["status"] == "not_requested" and free["tasks"]
    assert client.post(f"/api/scans/{first}/plan", json={}).status_code == 400  # no key

    sent = []

    def create(messages, **kwargs):
        sent.append(messages[0]["content"])
        ids = re.findall(r"^\[(T\d+)\]", sent[-1], re.M)
        return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(Planner().reply(ids)))])
    fake = SimpleNamespace(messages=SimpleNamespace(create=create))
    monkeypatch.setattr("app.services.llm.LLMClient._init_client", lambda self: setattr(self, "client", fake))
    keys = {"llm_provider": "anthropic", "api_key": "sk-ant-x"}
    for _ in range(2):  # the second one is answered from saved replies
        made = client.post(f"/api/scans/{first}/plan", json=keys).json()
        assert made["ai"]["status"] == "completed"
    assert len(sent) == 1
    assert client.get(f"/api/scans/{first}/plan").json() == made
    assert "Do T1" in client.get(f"/api/scans/{first}/plan.md").text

    (repo / "a.py").write_text(SQL)
    (repo / "b.py").unlink()
    second = client.post(f"/api/scans/{first}/rescan", json={}).json()["id"]
    assert second != first
    _wait(second)
    changes = client.get(f"/api/scans/{second}/comparison").json()
    assert {f["issue"]["file"] for f in changes["fixed"]} == {"a.py", "b.py"}
    assert not changes["unconfirmed"] and not changes["new"] and changes["remaining"]

    page = client.get(f"/api/scans/{second}/audit-report", params={"framework": "pci"})
    assert page.headers["content-disposition"].startswith("attachment")
    assert "Fixed since the earlier scan" in page.text
    assert client.get(f"/api/scans/{second}/audit-report", params={"framework": "x"}).status_code == 400
    for name, start in (("pdf", b"%PDF"), ("docx", b"PK")):
        file = client.get(f"/api/scans/{second}/audit-report", params={"format": name, "detail": "all"})
        assert file.content.startswith(start) and file.headers["content-disposition"].endswith(f'clarix-report.{name}"')
    assert client.get(f"/api/scans/{second}/comparison", params={"baseline": "x"}).status_code == 404

    client.delete(f"/api/scans/{first}")
    assert scans.get_plan(first, None) is None


def test_scans_of_other_code_are_not_compared(client, repo, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (other / "a.py").write_text(EVAL)
    _wait(scans.start(AnalyzeRequest(source=str(other), analysis_mode="static")))
    second = _wait(scans.start(AnalyzeRequest(source=str(repo), analysis_mode="static")))
    assert scans.previous_id(second) is None


# --- the command line -----------------------------------------------------------------------


def test_the_loop_on_the_command_line(repo, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "openai_api_key", None)
    old, new, page = (str(tmp_path / n) for n in ("old.json", "new.json", "audit.html"))
    (repo / "a.py").write_text(EVAL + SQL)
    main(["scan", str(repo), "--format", "json", "-o", old])
    (repo / "a.py").write_text(SQL)
    capsys.readouterr()
    main(["scan", str(repo), "--format", "json", "-o", new, "--baseline", old])
    assert " 1 fixed, 0 not confirmed" in capsys.readouterr().err
    assert main(["compare", old, new]) == 0
    assert "Fixed:" in capsys.readouterr().out
    assert main(["compare", new, old]) == 1  # new findings
    assert main(["plan", old, "--framework", "pci"]) == 0
    assert "# Fix plan for repo" in capsys.readouterr().out
    assert main(["plan", old, "--ai"]) == 2
    assert main(["audit", new, "--baseline", old, "-o", page]) == 0
    assert "Fixed since the earlier scan" in (tmp_path / "audit.html").read_text(encoding="utf-8")
    (tmp_path / "bad.json").write_text("{}")
    assert main(["plan", str(tmp_path / "bad.json")]) == 2


def test_a_report_from_before_coverage_was_recorded_is_refused():
    report = ProjectReport(repo_name="x", source_type="local")
    with pytest.raises(ValueError, match="Scan again"):
        compare(report, report)
