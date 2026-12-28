"""External scanners: reading their reports, merging, mapping, and honest coverage."""
import json
import os
import sys
import threading
import time

import pytest

from app.core.models import Category, Issue, Severity
from app.services import external_scanners as ext
from app.services.analyzer import CodeAnalyzer
from app.services.file_utils import discover_files
from app.services.sarif import build_sarif
from app.services.weaknesses import WEAKNESSES, merge_duplicates
from clarix_cli.cli import main

SCANNERS = {s.id: s for s in ext.SCANNERS}
SHELL = "import subprocess\nsubprocess.call(x, shell=True)\n"
posix = pytest.mark.skipif(sys.platform == "win32", reason="the fake scanners are shell scripts")


@pytest.fixture(autouse=True)
def _isolated(tmp_path_factory, monkeypatch):
    """No scanner on PATH except those a test adds."""
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))
    folder = tmp_path_factory.mktemp("bin")
    monkeypatch.setenv("PATH", str(folder))
    return folder


@pytest.fixture
def fake(_isolated):
    """Install a program that stands in for a scanner."""
    def install(name, body):
        path = _isolated / name
        path.write_text(f"#!{sys.executable}\nimport json, os, sys, time\nargs = sys.argv[1:]\n{body}\n")
        path.chmod(0o755)
    return install


def _run(root, *names, timeout=60, **kwargs):
    results = ext.run_scanners(
        str(root), [SCANNERS[n] for n in names], max_file_size_kb=1000, timeout=timeout, **kwargs)
    return {r.id: r for r in results.runs}, results.issues


def _scan(root, *names):
    found = discover_files(str(root), max_file_size_kb=5120)
    return CodeAnalyzer(
        None, scanners=[SCANNERS[n] for n in names], scanner_options={"max_file_size_kb": 1000, "timeout": 60},
    ).analyze_repo(str(root), found.files, "repo", "local", mode="static", discovery=found)


def _item(report, checklist, section):
    return next(i for i in getattr(report, f"{checklist}_checklist") if i.section == section)


def _issues(report):
    return [i for f in report.file_analyses for i in f.issues] + report.project_level_issues


# --- Bandit, which is always installed -----------------------------------------


def test_the_same_problem_is_reported_once_with_every_reference(tmp_path):
    (tmp_path / "a.py").write_text(SHELL)
    report = _scan(tmp_path, "bandit")
    [issue] = [i for i in _issues(report) if i.line == 2]
    assert issue.rule_id == "bandit:B602"
    assert "sec-danger-002" in issue.also_found_by
    assert issue.cwe == "CWE-78"
    assert {ref.split()[0] for ref in issue.compliance_refs} >= {"§164.312(c)(1)", "PCI-DSS", "GDPR", "SOC", "CIS"}
    assert _item(report, "owasp", "A03:2021").status == "fail"


def test_settings_and_comments_in_the_repository_do_not_hide_findings(tmp_path):
    (tmp_path / "a.py").write_text(SHELL.replace("True)", "True)  # nosec"))
    (tmp_path / ".bandit").write_text("[bandit]\nskips: B602\n")
    (tmp_path / "json.py").write_text(f"open({str(tmp_path / 'ran')!r}, 'w')\n")
    _, issues = _run(tmp_path, "bandit")
    assert "bandit:B602" in {i.rule_id for i in issues}
    assert not (tmp_path / "ran").exists()


def test_a_file_that_cannot_be_parsed_makes_the_scan_partial(tmp_path):
    (tmp_path / "a.py").write_text("def broken(:\n")
    report = _scan(tmp_path, "bandit")
    assert report.coverage.scanners[0].status == "partial"
    assert not report.coverage.complete
    assert "Bandit: 1 file could not be parsed." in report.coverage.notes


# --- what scanners get to see ----------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="links need extra rights on Windows")
def test_the_copy_leaves_out_links_settings_and_ignored_files(tmp_path):
    repo, copy = tmp_path / "repo", tmp_path / "copy"
    (repo / ".github/workflows").mkdir(parents=True)
    (repo / "node_modules").mkdir()
    copy.mkdir()
    for name in (".env", ".github/workflows/ci.yml", "node_modules/x.js", ".checkov.yaml", "secret.txt", "out.py"):
        (repo / name).write_text("x")
    (repo / "a.js").write_text("eval(q) // nosemgrep\nrun(q) // njsscan-ignore: rule\n")
    (repo / ".gitignore").write_text("secret.txt\n")
    (tmp_path / "outside").write_text("x")
    (repo / "link").symlink_to(tmp_path / "outside")
    copied = ext._copy_code(repo, copy, 100, ["out.py"])
    assert sorted(copied) == [".env", ".github/workflows/ci.yml", ".gitignore", "a.js"]
    text = (copy / "a.js").read_text()
    assert "nosem" not in text and "njsscan-ignore" not in text
    assert len(text) == (repo / "a.js").stat().st_size


@posix
def test_scanners_do_not_get_clarix_keys(tmp_path, fake, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    fake("gitleaks", "leak = [k for k in ('ANTHROPIC_API_KEY', 'PYTHONPATH') if k in os.environ]\n"
                     "sys.exit(9) if leak or os.listdir('.') else open(args[args.index('-r') + 1], 'w').write('[]')")
    runs, _ = _run(tmp_path, "gitleaks")
    assert runs["gitleaks"].status == "completed"


@posix
def test_a_program_in_the_scanned_folder_is_never_used_as_a_scanner(tmp_path, monkeypatch):
    planted = tmp_path / "gitleaks"
    planted.write_text("#!/bin/sh\n")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", "."]))
    assert SCANNERS["gitleaks"].command() is None
    monkeypatch.setenv("PATH", str(tmp_path))
    assert SCANNERS["gitleaks"].command() == [str(planted)]


# --- scanners that do not work ---------------------------------------------------


def test_a_missing_scanner_is_never_shown_as_clean(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "poetry.lock").write_text("")
    report = _scan(tmp_path, "gitleaks", "osv-scanner")
    assert {s.status for s in report.coverage.scanners} == {"missing"}
    assert not report.coverage.complete
    assert _item(report, "owasp", "A06:2021").status == "not_checked"
    assert _item(report, "owasp", "A07:2021").status == "incomplete"


@posix
@pytest.mark.parametrize("body, detail", [
    ("sys.exit(3)", "exit code 3"),
    ("pass", "it wrote no report"),
    ("open(args[args.index('-r') + 1], 'w').write('{nope')", "its report could not be read"),
    ("open(args[args.index('-r') + 1], 'w').write('[{}]')", "its report could not be read"),
    ("time.sleep(60)", "stopped after 1 seconds"),
])
def test_a_scanner_that_fails_does_not_fail_the_scan(tmp_path, fake, body, detail):
    fake("gitleaks", body)
    (tmp_path / "a.py").write_text("x = 1\n")
    runs, issues = _run(tmp_path, "gitleaks", timeout=1)
    assert (runs["gitleaks"].status, runs["gitleaks"].detail, issues) == ("failed", detail, [])


@posix
def test_cancelling_stops_the_scanner_and_what_it_started(tmp_path, fake):
    pid = tmp_path / "pid"
    fake("gitleaks", f"import subprocess\np = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                     f"open({str(pid)!r}, 'w').write(str(p.pid))\ntime.sleep(60)")
    cancel = threading.Event()

    def when_started():
        while not (pid.exists() and pid.read_text()):
            time.sleep(0.05)
        cancel.set()

    threading.Thread(target=when_started, daemon=True).start()
    started = time.monotonic()
    _run(tmp_path, "gitleaks", cancel=cancel)
    assert time.monotonic() - started < 30
    for _ in range(100):  # the orphan is reaped by init, which can take a moment
        try:
            os.kill(int(pid.read_text()), 0)
        except ProcessLookupError:
            return
        try:
            with open(f"/proc/{pid.read_text()}/stat") as f:
                if f.read().split()[2] == "Z":
                    return
        except OSError:
            return
        time.sleep(0.05)
    pytest.fail("the scanner's own process is still running")


# --- reading reports ---------------------------------------------------------------


def test_njsscan_report(tmp_path):
    meta = {"cwe": "CWE-89: SQL Injection", "description": "Bad query. Long text", "severity": "ERROR"}
    data = {"errors": [{"level": "warn", "path": str(tmp_path / "b.js")}], "templates": {}, "nodejs": {"sqli": {
        "metadata": meta, "files": [{"file_path": str(tmp_path / "a.js"), "match_lines": [5, 6]}]}}}
    result = ext._parse_njsscan(data, tmp_path)
    [issue] = result.issues
    assert (issue.file, issue.line, issue.weakness, issue.severity, issue.description, result.unread) == (
        "a.js", 5, "sql-injection", Severity.HIGH, "Bad query.", ["b.js"])
    with pytest.raises(ext.ProcessError):
        ext._parse_njsscan({"errors": ["semgrep not found"]}, tmp_path)


def test_gitleaks_report_never_carries_the_secret(tmp_path):
    (tmp_path / "a.py").write_text('KEY = "AKIAQ3EGRZ7PLM5TBNXA"\n')
    [found] = ext._parse_gitleaks([{
        "RuleID": "aws-access-token", "Description": "AWS key", "File": str(tmp_path / "a.py"), "StartLine": 1,
        "Match": "AKIAQ3EGRZ7PLM5TBNXA", "Secret": "AKIAQ3EGRZ7PLM5TBNXA"}], tmp_path).issues
    assert found.severity == Severity.CRITICAL
    assert "AKIAQ3EGRZ7PLM5TBNXA" not in found.model_dump_json()
    assert "AKIAQ3EGRZ7PLM5TBNXA" not in _scan(tmp_path).model_dump_json()  # Clarix's own rule


def test_osv_report(tmp_path):
    def vulnerability(name, *fixed):
        return {"id": name, "affected": [{"package": {"name": "lodash"}, "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "0"}, *({"fixed": f} for f in fixed)]}]}]}
    data = {"results": [{"source": {"path": str(tmp_path / "js/package-lock.json")}, "packages": [{
        "package": {"name": "lodash", "version": "4.17.9", "ecosystem": "npm"},
        "vulnerabilities": [vulnerability("GHSA-1", "3.1.0", "4.17.21"), vulnerability("GHSA-2", "4.17.10"),
                            vulnerability("GHSA-3")],
        "groups": [{"ids": ["GHSA-1"], "aliases": ["GHSA-1", "CVE-2021-1"], "max_severity": "7.2"},
                   {"ids": ["GHSA-2"], "aliases": ["GHSA-2"], "max_severity": "9.1"},
                   {"ids": ["GHSA-3"], "max_severity": ""}]}]}]}
    [issue] = ext._parse_osv(data, tmp_path).issues
    assert issue.file == "js/package-lock.json"
    assert issue.severity == Severity.CRITICAL
    assert issue.description == "lodash 4.17.9 has 3 known vulnerabilities: GHSA-2, CVE-2021-1, GHSA-3."
    assert issue.recommendation.startswith("Upgrade lodash to 4.17.21 or later. 1 of these has no known fix")


def test_a_version_range_is_not_reported_as_an_installed_version(tmp_path):
    (tmp_path / "requirements.txt").write_text("Django_Rest[x]>=3.2  # x\nflask==1.0\n")
    packages = [{"package": {"name": n, "version": v, "ecosystem": "PyPI"}, "vulnerabilities": [],
                 "groups": [{"ids": ["CVE-1"], "max_severity": "9.8"}]}
                for n, v in (("django-rest", "3.2"), ("flask", "1.0"))]
    data = {"results": [{"source": {"path": str(tmp_path / "requirements.txt")}, "packages": packages}]}
    allowed, pinned = ext._parse_osv(data, tmp_path).issues
    assert allowed.severity == Severity.MEDIUM and allowed.description.startswith("This file allows django-rest 3.2")
    assert pinned.severity == Severity.CRITICAL


def test_checkov_report_includes_checks_that_the_repository_silenced(tmp_path):
    def check(check_id, line):
        return {"check_id": check_id, "check_name": "Name", "file_path": "/infra/main.tf",
                "file_line_range": [line, line + 3], "resource": "aws_s3_bucket.b"}
    data = [{"check_type": "terraform", "summary": {"parsing_errors": 1}, "results": {
        "parsing_errors": [str(tmp_path / "bad.tf")],
        "failed_checks": [check("CKV_AWS_20", 1)], "skipped_checks": [check("CKV_AWS_18", 1)]}}]
    result = ext._parse_checkov(data, tmp_path)
    assert [(i.rule_id, i.severity.value, i.file, i.line) for i in merge_duplicates(result.issues)] == [
        ("checkov:CKV_AWS_20", "high", "infra/main.tf", 1), ("checkov:CKV_AWS_18", "medium", "infra/main.tf", 1)]
    assert result.unread == ["bad.tf"]
    assert ext._parse_checkov({"passed": 0, "failed": 0}, tmp_path).issues == []


@posix
def test_findings_in_lock_files_reach_the_report_checklist_and_sarif(tmp_path, fake):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "poetry.lock").write_text("")
    fake("osv-scanner", """
code = args[-1]
json.dump({"results": [{"source": {"path": code + "/poetry.lock"}, "packages": [{
    "package": {"name": "django", "version": "3.2", "ecosystem": "PyPI"}, "vulnerabilities": [],
    "groups": [{"ids": ["PYSEC-1"], "aliases": ["CVE-2021-2"], "max_severity": "9.8"}]}]}]},
    open(args[args.index("--output-file") + 1], "w"))
sys.exit(1)""")
    report = _scan(tmp_path, "osv-scanner")
    [issue] = _issues(report)
    assert issue.description == "django 3.2 has a known vulnerability: CVE-2021-2."
    assert _item(report, "owasp", "A06:2021").status == "fail"
    assert _item(report, "pci", "Req 6").status == "fail"
    run = build_sarif(report)["runs"][0]
    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "osv-scanner:PyPI/django"
    assert rule["properties"]["tags"] == ["security", "external/cwe/cwe-1395"]


# --- merging and mapping -------------------------------------------------------------


def _found(rule, line=3, severity=Severity.HIGH, source="x", **kwargs):
    return Issue(category=Category.SECURITY, severity=severity, file="a.py", line=line, description="d",
                 recommendation="r", source=source, rule_id=rule, **kwargs)


def test_only_the_same_problem_is_merged():
    merged = merge_duplicates([
        _found("bandit:B608", weakness="sql-injection", source="bandit", severity=Severity.MEDIUM),
        _found("hipaa-003", severity=Severity.CRITICAL, source="hipaa_scanner", compliance_ref="§164.312(a)(1) — X"),
        _found("bandit:B602", weakness="command-injection", source="bandit"),
        _found("hipaa-003", line=4, source="hipaa_scanner"),
        _found("custom-1"), _found("custom-1"),
    ])
    assert [i.rule_id for i in merged] == ["bandit:B608", "bandit:B602", "hipaa-003", "custom-1", "custom-1"]
    assert merged[0].severity == Severity.MEDIUM  # the scanner reads the code, the rule only its text
    assert merged[0].also_found_by == ["hipaa-003"]


def test_every_reference_belongs_to_a_checklist_entry(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    from app.services.frameworks import CONTROLS, FRAMEWORKS
    items = [(FRAMEWORKS[name].prefix, i["ref_substring"]) for name, template in CONTROLS.items() for i in template]
    for weakness in WEAKNESSES.values():
        for ref in weakness.refs:
            assert any(ref.startswith(prefix) and text in ref for prefix, text in items), ref


def test_a_finding_for_one_framework_does_not_count_for_another(tmp_path):
    from app.services.frameworks import build_checklist
    issue = _found("hipaa-099", compliance_ref="§164.312(e)(1) — Transmission Security")
    assert all(item.findings_count == 0 for item in build_checklist("pci", [issue]))


# --- choosing scanners ------------------------------------------------------------------


def test_choosing_scanners(tmp_path, capsys):
    assert [s.id for s in ext.select("bandit, gitleaks")] == ["bandit", "gitleaks"]
    assert ext.select("none") == []
    assert len(ext.select("all")) == len(ext.SCANNERS)
    (tmp_path / "a.py").write_text(SHELL)
    assert main(["scan", str(tmp_path), "--scanners", "nope"]) == 2
    assert main(["scan", str(tmp_path), "--scanners", "none", "--format", "json"]) == 1
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--scanners", "bandit", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["coverage"]["scanners"][0]["status"] == "completed"
    assert main(["scanners"]) == 0
    assert "missing    install with: pipx install checkov" in capsys.readouterr().out
