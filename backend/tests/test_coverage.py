"""The report must say what was not checked, and never call that clean."""
import pytest

from app.core.models import SecurityRule
from app.services import fp_store, rules_store, scanner_common
from app.services.analyzer import CodeAnalyzer
from app.services.file_utils import discover_files
from app.services.sarif import all_issues, build_sarif

CHECKLISTS = ("hipaa", "pci", "gdpr", "soc2", "owasp", "cis")
KEY = 'KEY = "AKIATESTTESTTEST1234"\n'


@pytest.fixture(autouse=True)
def _no_marks(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))


class StubLLM:
    provider = "stub"
    model = "stub"

    def __init__(self, reply=None, synthesis=None):
        self.reply = reply or (lambda path: {"issues": [], "summary": "ok"})
        self.synthesis = synthesis or (lambda: {"overall_assessment": "fine", "overall_risk_score": 0})
        self.sent = []

    def analyze_file(self, path, language, content, frameworks=None, context="", first_line=1, of_lines=None):
        self.sent.append(path)
        return self.reply(path)

    def analyze_bundle(self, files, frameworks=None):
        self.sent += [f["path"] for f in files]
        return self.reply("bundle")

    def synthesize_project(self, summaries, issues, frameworks=None):
        return self.synthesis()


def _scan(root, llm=None, mode="static", max_file_size_kb=5120, max_files=None, **kwargs):
    found = discover_files(str(root), max_file_size_kb=max_file_size_kb, max_files=max_files)
    return CodeAnalyzer(llm, **kwargs).analyze_repo(
        str(root), found.files, "repo", "local", mode=mode, discovery=found,
    )


def _statuses(report):
    return {item.status for name in CHECKLISTS for item in getattr(report, f"{name}_checklist")}


def _write(root, n, text="x = 1\n"):
    for i in range(n):
        (root / f"m{i:03}.py").write_text(text)


# --- static ------------------------------------------------------------------


def test_every_file_is_scanned_past_the_ai_limits(tmp_path):
    _write(tmp_path, 250)
    (tmp_path / "zz_big.py").write_text("# pad\n" * 20_000 + KEY)
    report = _scan(tmp_path)
    assert report.coverage.files_scanned == report.coverage.files_found == 251
    assert [(i.file, i.line) for i in all_issues(report) if i.rule_id == "sec-secret-000"] == [("zz_big.py", 20_001)]


def test_clean_scan_reports_no_findings(tmp_path):
    _write(tmp_path, 1)
    report = _scan(tmp_path)
    assert report.coverage.complete
    assert report.coverage.notes == []
    assert "no_findings" in _statuses(report)
    assert "incomplete" not in _statuses(report)


def test_skipped_files_are_listed_and_make_checklists_incomplete(tmp_path):
    _write(tmp_path, 3)
    (tmp_path / "big.py").write_text("#" * 3000)
    report = _scan(tmp_path, max_file_size_kb=2, max_files=2)
    assert {f.path for f in report.coverage.files_not_scanned} == {"big.py", "m002.py"}
    assert not report.coverage.complete
    assert "no_findings" not in _statuses(report)
    assert "2 source files of 4 were not scanned." in report.coverage.notes


def test_unreadable_file_is_not_counted_as_scanned(tmp_path, monkeypatch):
    _write(tmp_path, 2)
    from app.services import analyzer
    real = analyzer.read_file_content
    monkeypatch.setattr(analyzer, "read_file_content", lambda p: None if p.name == "m001.py" else real(p))
    report = _scan(tmp_path)
    assert [f.path for f in report.coverage.files_not_scanned] == ["m001.py"]


def test_left_out_folders_and_files_are_named(tmp_path):
    _write(tmp_path, 1)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / ".env").write_text("A=1")
    (tmp_path / "logo.bin").write_text("x")
    c = _scan(tmp_path).coverage
    assert (c.excluded_directories, c.hidden_files, c.unsupported_files) == (["node_modules"], 1, 1)


def test_utf16_files_are_read(tmp_path):
    (tmp_path / "s.ps1").write_text(KEY, encoding="utf-16")
    assert any(i.rule_id == "sec-secret-000" for i in all_issues(_scan(tmp_path)))


def test_rules_turned_off_are_not_a_pass(tmp_path, monkeypatch):
    _write(tmp_path, 1)
    off = [r.model_copy(update={"enabled": False}) for r in rules_store.get_all_rules()]
    monkeypatch.setattr(rules_store, "_load", lambda: off)
    report = _scan(tmp_path)
    assert _statuses(report) == {"not_checked"}
    assert not report.coverage.complete


def test_rule_that_times_out_is_reported(tmp_path, monkeypatch):
    slow = SecurityRule(
        id="slow", name="slow", pattern=r"^(\w|\w\w)*$", severity="low", description="d", recommendation="r",
        scanner="security", rule_type="dangerous",
    )
    monkeypatch.setattr(rules_store, "_load", lambda: [slow])
    monkeypatch.setattr(scanner_common, "SEARCH_TIMEOUT_SECONDS", 0.1)
    (tmp_path / "a.py").write_text("a" * 60 + "!\n")
    c = _scan(tmp_path).coverage
    assert [(f.path, f.reason) for f in c.files_partly_scanned] == [("a.py", "1 rule timed out")]


def test_hidden_findings_are_counted(tmp_path):
    (tmp_path / "a.py").write_text(KEY)
    fp_store.add_mark(file_path="a.py", reason="test", rule_id="sec-secret-000")
    assert "1 finding was hidden by false-positive marks." in _scan(tmp_path).coverage.notes


# --- AI ----------------------------------------------------------------------


def test_one_failed_call_does_not_lose_the_scan(tmp_path):
    _write(tmp_path, 10)

    def reply(path):
        if path == "m004.py":
            raise RuntimeError("bad key sk-secret")
        return {"issues": [{"category": "bug", "severity": "low", "description": "d"}], "summary": "s"}
    report = _scan(tmp_path, StubLLM(reply), "per_file")
    assert report.coverage.ai.files_reviewed == 9
    assert [f.path for f in report.coverage.ai.files_failed] == ["m004.py"]
    assert len([i for i in all_issues(report) if i.source == "llm"]) == 9
    assert "sk-secret" not in report.model_dump_json()


def test_ai_review_stops_when_every_call_fails(tmp_path):
    _write(tmp_path, 20)

    def reply(path):
        raise RuntimeError
    llm = StubLLM(reply)
    report = _scan(tmp_path, llm, "per_file")
    assert len(llm.sent) == 5
    assert len(report.coverage.ai.files_not_reviewed) == 15
    assert report.coverage.files_scanned == 20


@pytest.mark.parametrize("mode", ["per_file", "bundle"])
@pytest.mark.parametrize("bad", [{"_failed": True, "issues": []}, {}, [], {"issues": None}])
def test_unreadable_reply_is_a_failure_not_a_clean_file(tmp_path, mode, bad):
    _write(tmp_path, 3)
    report = _scan(tmp_path, StubLLM(lambda path: bad), mode)
    assert report.coverage.ai.files_reviewed == 0
    assert len(report.coverage.ai.files_failed) == 3
    assert "AI review failed on 3 files." in report.coverage.notes


def test_files_with_findings_are_sent_to_ai_first(tmp_path):
    _write(tmp_path, 5)
    (tmp_path / "zz.py").write_text(KEY)
    llm = StubLLM()
    report = _scan(tmp_path, llm, "per_file", max_ai_files=2)
    assert llm.sent == ["zz.py", "m000.py"]
    assert len(report.coverage.ai.files_not_reviewed) == 4


def test_unusable_ai_findings_are_counted(tmp_path):
    _write(tmp_path, 1)
    issues = [
        {"file": "m000.py", "severity": "low", "category": "bug", "description": "ok"},
        {"file": "m000.py", "severity": "urgent"},
        {"file": "elsewhere.py", "severity": "low"},
        "text",
    ]
    report = _scan(tmp_path, StubLLM(lambda path: {"issues": issues}), "bundle")
    assert report.coverage.ai.findings_dropped == 3
    assert len(all_issues(report)) == 1


def test_failed_architecture_review_is_reported(tmp_path):
    _write(tmp_path, 1)
    report = _scan(tmp_path, StubLLM(synthesis=lambda: {"_failed": True}), "per_file")
    assert report.overall_risk_score == 0
    assert "The architecture review did not complete: AI reply was unreadable." in report.coverage.notes


# --- exports -----------------------------------------------------------------


def test_each_finding_is_exported_once(tmp_path):
    (tmp_path / "a.py").write_text(KEY)
    (tmp_path / "requirements.txt").write_text("x")
    report = _scan(tmp_path)
    results = build_sarif(report)["runs"][0]["results"]
    assert sorted(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results) == [
        "a.py", "requirements.txt",
    ]


def test_sarif_carries_the_gaps(tmp_path):
    _write(tmp_path, 2)
    invocation = build_sarif(_scan(tmp_path, max_files=1))["runs"][0]["invocations"][0]
    assert [n["message"]["text"] for n in invocation["toolExecutionNotifications"]] == [
        "1 source file of 2 was not scanned.",
    ]


def test_cli_exports_once_and_warns(tmp_path, capsys):
    import json

    from clarix_cli.cli import main
    (tmp_path / "a.py").write_text(KEY)
    (tmp_path / "b.py").write_text(KEY)
    assert main(["scan", str(tmp_path), "--format", "sarif", "--max-files", "1"]) == 1
    out, err = capsys.readouterr()
    assert len(json.loads(out)["runs"][0]["results"]) == 1
    assert "1 source file of 2 was not scanned." in err


def test_excluded_files_are_listed_as_not_scanned(tmp_path, capsys):
    import json

    from clarix_cli.cli import main
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "sample.py").write_text("eval(user_input)\n")
    (tmp_path / "rules.py").write_text("eval(user_input)\n")
    (tmp_path / "app.py").write_text("x = 1\n")

    code = main(["scan", str(tmp_path), "--format", "sarif", "--exclude", "tests/", "--exclude", "rules.py"])

    out = capsys.readouterr()
    run = json.loads(out.out)["runs"][0]
    assert code == 0
    assert run["results"] == []
    listed = run["invocations"][0]["properties"]["filesNotScanned"]
    assert {f["path"] for f in listed} == {"tests/sample.py", "rules.py"}
    assert "2 source files of 3 were not scanned" in out.err
