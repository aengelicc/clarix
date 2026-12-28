"""No silent gaps, severities that hold up, and false-positive marks that hide one line only."""
import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.models import Category, Issue, Severity
from app.main import app
from app.services import context, external_scanners, file_utils, fp_store, rules_store
from app.services.analyzer import CodeAnalyzer
from app.services.compare import compare
from app.services.file_utils import discover_files
from app.services.sarif import all_issues
from app.services.scanner_common import scan_rules
from app.services.weaknesses import merge_duplicates
from tests.test_scans import _until

KEY = 'KEY = "AKIATESTTESTTEST1234"\n'


@pytest.fixture(autouse=True)
def _state(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))
    monkeypatch.setattr(settings, "scanners", "none")


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _commit_all(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "add", "-f", ".")


def _scan(root: Path, scanners="none", **kwargs):
    found = discover_files(str(root), max_file_size_kb=5120, **kwargs)
    return CodeAnalyzer(
        None, scanners=external_scanners.select(scanners), scanner_options={"max_file_size_kb": 5120, "timeout": 60},
    ).analyze_repo(str(root), found.files, "repo", "local", discovery=found)


def _scanned(report) -> set[str]:
    return {Path(fa.file_path).as_posix() for fa in report.file_analyses}


def _found(report) -> list[tuple[str, int | None]]:
    return sorted({(i.file, i.line) for i in all_issues(report)})


def _hits(language: str, code: str) -> dict[str | None, Severity]:
    return {i.rule_id: i.severity for i in scan_rules("f", language, code)}


def _statuses(report) -> set[str]:
    return {c.status for name in ("hipaa", "pci", "gdpr", "soc2", "owasp", "cis") for c in getattr(report, f"{name}_checklist")}


# --- 1. files that were skipped without a word ---------------------------------------


@pytest.mark.parametrize("name", [
    "a.html", "a.htm", "a.jinja", "a.jinja2", "a.html.j2", "a.vue", "a.svelte", "a.ejs", "a.hbs", "a.psm1", "a.psd1",
    "a.mjs", "a.cjs", "a.mts", "a.hpp",
])
def test_every_source_type_is_read(tmp_path, name):
    _write(tmp_path, {name: KEY})
    report = _scan(tmp_path)
    assert "sec-secret-000" in {i.rule_id for i in all_issues(report)}
    assert report.file_analyses[0].language != "Unknown"


def test_a_committed_file_is_scanned_even_when_gitignore_names_it(tmp_path):
    _write(tmp_path, {".gitignore": "*.log.py\nhidden.py\n", "ok.py": "x = 1\n", "hidden.py": KEY})
    _commit_all(tmp_path)
    _write(tmp_path, {"local.log.py": KEY})  # ignored and not committed
    report = _scan(tmp_path)
    assert _scanned(report) == {"ok.py", "hidden.py"}
    assert report.coverage.gitignored_files == 1


def test_the_scanners_get_the_same_files(tmp_path):
    repo, copy = tmp_path / "repo", tmp_path / "copy"
    _write(repo, {".gitignore": "hidden.py\nlocal.py\n", "hidden.py": KEY, "node_modules/a.js": "x", "build/b.py": "x"})
    _commit_all(repo)
    _write(repo, {"local.py": KEY})
    copy.mkdir()
    assert sorted(external_scanners._copy_code(repo, copy, 100, [])) == [".gitignore", "hidden.py"]


def test_a_subfolder_of_a_checkout_knows_what_is_committed(tmp_path):
    _write(tmp_path, {"app/.gitignore": "hidden.py\n", "app/hidden.py": KEY})
    _commit_all(tmp_path)
    assert _scanned(_scan(tmp_path / "app")) == {"hidden.py"}


def test_without_git_gitignore_is_followed(tmp_path):
    _write(tmp_path, {".gitignore": "hidden.py\n", "ok.py": "x = 1\n", "hidden.py": KEY, "build/b.py": KEY})
    report = _scan(tmp_path)
    assert _scanned(report) == {"ok.py"} and report.coverage.complete


@pytest.mark.parametrize("folder", ["build", "dist", "env", "target", "vendor", "coverage", "src/build"])
def test_committed_code_in_a_skipped_folder_is_named(tmp_path, folder):
    _write(tmp_path, {"ok.py": "x = 1\n", f"{folder}/b.py": KEY, f"{folder}/deep/c.py": KEY})
    _commit_all(tmp_path)
    report = _scan(tmp_path)
    assert not report.coverage.complete
    [note] = report.coverage.notes
    assert f"{folder}/" in note and "2 source files" in note
    assert "no_findings" not in _statuses(report)


def test_dependencies_and_build_results_need_no_note(tmp_path):
    _write(tmp_path, {"ok.py": "x = 1\n", "node_modules/a/build/b.js": "x"})
    _commit_all(tmp_path)
    _write(tmp_path, {"build/b.py": KEY})  # not committed
    assert _scan(tmp_path).coverage.notes == []


def test_committed_code_in_hidden_folders_is_scanned(tmp_path):
    _write(tmp_path, {"ok.py": "x = 1\n", ".github/scripts/a.py": KEY, ".github/workflows/ci.yml": "a: 1\n", ".x.js": KEY})
    _commit_all(tmp_path)
    _write(tmp_path, {".local/b.py": KEY})
    report = _scan(tmp_path)
    assert _scanned(report) == {"ok.py", ".github/scripts/a.py", ".x.js"}
    assert report.coverage.excluded_directories == [".local"]


def test_source_types_without_rules_are_named(tmp_path):
    _write(tmp_path, {"ok.py": "x = 1\n", "a.lua": "x", "b.lua": "x", "logo.bin": "x"})
    report = _scan(tmp_path)
    assert [(f.path, f.reason) for f in report.coverage.source_left_out] == [("*.lua", "2 files of a type that Clarix does not read")]
    assert "no_findings" not in _statuses(report)


def test_a_checkout_that_git_cannot_read_is_not_complete(tmp_path):
    _write(tmp_path, {".git/HEAD": "broken", ".gitignore": "hidden.py\n", "ok.py": "x = 1\n", "hidden.py": KEY})
    report = _scan(tmp_path)
    assert not report.coverage.complete and "git" in report.coverage.notes[0]


def test_settings_in_a_checkout_cannot_run_a_program(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, {"ok.py": "x = 1\n"})
    _commit_all(repo)
    hook = tmp_path / "hook"
    hook.write_text(f"#!/bin/sh\ntouch '{tmp_path / 'ran'}'\n")
    hook.chmod(0o755)
    _git(repo, "config", "core.fsmonitor", str(hook))
    _scan(repo)
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize("name, code, rule", [
    ("a.html", "<p>{{ bio|safe }}</p>", "sec-tmpl-000"),
    ("a.j2", "{% autoescape false %}", "sec-tmpl-001"),
    ("a.html", "{% autoescape off %}", "sec-tmpl-001"),
    ("a.vue", '<p v-html="bio"></p>', "sec-tmpl-002"),
    ("a.svelte", "{@html bio}", "sec-tmpl-003"),
    ("a.html", "<script>box.innerHTML = bio</script>", "sec-tmpl-004"),
])
def test_template_rules(tmp_path, name, code, rule):
    _write(tmp_path, {name: code})
    [issue] = all_issues(_scan(tmp_path))
    assert rule in [issue.rule_id, *issue.also_found_by] and issue.weakness == "xss"


@pytest.mark.parametrize("code", [
    "{{ bio }}", "{{ bio|safe_name }}", "{% autoescape true %}", "<p>Is it |safe?</p>", "box.innerHTML = '';",
])
def test_template_rules_accept_escaped_output(code):
    assert not [r for r in _hits("HTML", code) if r.startswith("sec-tmpl")]


# --- 2. correct JWT code ----------------------------------------------------------------


@pytest.mark.parametrize("code", [
    'jwt.decode(token, KEY, algorithms=["HS256"])',
    'claims = jwt.decode(token, get_key(kid), algorithms=ALGORITHMS, audience="none-of-these")',
    "jwt.verify(token, key, { algorithms: ['RS256'] })",
    'jwt.decode(token, KEY, algorithms=["HS256"], options={"verify_signature": True})',
])
def test_correct_jwt_code_gives_no_finding(code):
    assert _hits("Python", code) == {}


@pytest.mark.parametrize("code", [
    "jwt.decode(token, key, verify=False)",
    'jwt.decode(token, get_key(), options={"verify_signature": False})',
    'token, options={"verify_signature": False},',
    'jwt.decode(token, key, algorithms=["none"])',
    'jwt.decode(token, key, algorithms=["HS256", "none"])',
    "jwt.verify(token, key, { algorithms: ['none'] })",
])
def test_unchecked_jwt_code_is_reported(code):
    assert "owasp-021" in _hits("Python", code)


# --- 3. severity ----------------------------------------------------------------------------


def _issue(rule, severity, source="owasp_scanner", weakness="sql-injection"):
    return Issue(category=Category.SECURITY, severity=severity, file="a.py", line=1, description="d", recommendation="r",
                 source=source, rule_id=rule, weakness=weakness)


def test_the_scanner_decides_the_severity(tmp_path):
    _write(tmp_path, {"a.py": 'cur.execute(f"SELECT * FROM {TABLE} WHERE a = 1")\n'})
    [issue] = all_issues(_scan(tmp_path, "bandit"))
    assert (issue.rule_id, issue.severity) == ("bandit:B608", Severity.MEDIUM)
    assert "owasp-008" in issue.also_found_by


def test_a_secret_with_a_known_format_stays_critical():
    [issue] = merge_duplicates([
        _issue("gitleaks:generic-api-key", Severity.HIGH, "gitleaks", "secret"),
        _issue("sec-secret-000", Severity.CRITICAL, "security_scanner", "secret"),
    ])
    assert issue.severity == Severity.CRITICAL


def test_a_pattern_alone_is_critical_only_for_known_secret_formats():
    critical = {r.id for r in rules_store.get_all_rules() if r.severity == Severity.CRITICAL}
    assert critical == {"sec-secret-000", "sec-secret-004", "sec-secret-005", "sec-secret-006",
                        "sec-x-000", "sec-x-001", "sec-x-002", "sec-x-003", "sec-x-004"}


# --- 4. false-positive marks --------------------------------------------------------------


def test_a_mark_for_one_line_does_not_hide_a_new_line(tmp_path):
    _write(tmp_path, {"a.py": 'os.system("ls")\n'})
    [issue] = all_issues(_scan(tmp_path))
    fp_store.add_mark("a.py", "constant", rule_id=issue.rule_id, line_hash=issue.line_hash)
    _write(tmp_path, {"a.py": '# moved\nos.system("ls")\nos.system(request.args["cmd"])\n'})
    report = _scan(tmp_path)
    assert _found(report) == [("a.py", 3)]
    assert [s.issue.line for s in report.coverage.suppressed] == [2]


def test_a_merged_finding_is_hidden_only_by_a_mark_on_its_main_rule(tmp_path):
    _write(tmp_path, {"a.py": 'cur.execute(f"SELECT * FROM {TABLE} WHERE a = 1")\n'})
    [issue] = all_issues(_scan(tmp_path, "bandit"))
    fp_store.add_mark("a.py", "x", rule_id=issue.also_found_by[0])
    assert len(all_issues(_scan(tmp_path, "bandit"))) == 1
    fp_store.add_mark("a.py", "x", rule_id=issue.rule_id)
    assert all_issues(_scan(tmp_path, "bandit")) == []


def test_marks_from_older_versions_keep_working(tmp_path):
    _write(tmp_path, {"a.js": 'db.query("SELECT * FROM t WHERE id=" + a)\ndb.query("SELECT * FROM t WHERE id=" + b)\n'})
    fp_store._marks_path().write_text(json.dumps({"marks": [
        {"id": "1", "project": None, "file_path": "a.js", "rule_id": "owasp-008", "description_hash": None,
         "reason": "old", "marked_at": "2026-12-25T00:00:00+00:00", "marked_by": "user"}]}))
    assert all_issues(_scan(tmp_path)) == []


def test_choosing_what_a_mark_covers(tmp_path):
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    _write(tmp_path, {"a.py": "os.system(one)\nos.system(two)\n", "b.py": KEY})
    scan = client.post("/api/scans", json={"source": str(tmp_path), "analysis_mode": "static"}).json()["id"]
    _until(lambda: client.get(f"/api/scans/{scan}").json()["status"] == "completed")
    files = client.get(f"/api/scans/{scan}/report").json()["file_analyses"]
    first, second = files[0]["issues"]
    [secret] = files[1]["issues"]
    url = f"/api/scans/{scan}/false-positives"

    def mark(issue, **extra):
        return client.post(url, json={k: issue[k] for k in ("file", "rule_id", "description")} | {"reason": "x"} | extra)

    assert "line_hash" in mark(first).json()["detail"]  # two lines fit, so it has to say which
    assert mark(first, line_hash="0" * 16).status_code == 404
    one = mark(second, line_hash=second["line_hash"]).json()
    assert (one["scope"], one["line"], one["line_hash"]) == ("line", 2, second["line_hash"])
    whole = mark(first, scope="file").json()
    assert (whole["scope"], whole["line_hash"]) == ("file", None)
    assert len(client.get(url).json()) == 2
    # A fingerprint of a secret could be used to guess it, so there is none.
    assert mark(secret).json()["scope"] == "file"
    assert mark(secret, scope="line").status_code == 400


# --- 5. PowerShell ----------------------------------------------------------------------------


@pytest.mark.parametrize("code, rule", [
    ("Invoke-Expression $userInput", "sec-ps-000"),
    ("$cmd | iex", "sec-ps-000"),
    ('$p = ConvertTo-SecureString "S3cr)t!" -AsPlainText -Force', "sec-ps-001"),
    ("'S3cret!' | ConvertTo-SecureString -AsPlainText -Force", "sec-ps-001"),
    ("ConvertTo-SecureString -AsPlainText -Force -String 'S3cret!'", "sec-ps-001"),
    ("ConvertTo-SecureString $env:PW -AsPlainText -Force", "sec-ps-002"),
    ("iex (New-Object Net.WebClient).DownloadString($url)", "sec-ps-003"),
    ("irm https://example.com/x.ps1 | iex", "sec-ps-003"),
    ("[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }", "sec-ps-004"),
    ("Invoke-WebRequest $url -SkipCertificateCheck", "sec-ps-004"),
    ("powershell.exe -NoProfile -ExecutionPolicy Bypass -File a.ps1", "sec-ps-005"),
    ("Set-ExecutionPolicy Bypass -Scope Process", "sec-ps-005"),
    ("Write-Host $apiKey", "sec-ps-006"),
    ('Write-Output "The password is $password"', "sec-ps-006"),
])
def test_powershell_rules(code, rule):
    assert rule in _hits("PowerShell", code)


@pytest.mark.parametrize("code", [
    "Invoke-Expression 'Get-Date'",
    "ConvertTo-SecureString $encrypted -Key $k",
    "Invoke-WebRequest $url -OutFile a.zip",
    "Invoke-WebRequest $url -SkipCertificateCheck:$false",
    "Set-ExecutionPolicy RemoteSigned",
    "Write-Host 'Enter your password'",
    "Write-Host $tokenCount",
    "$indexer = 1",
])
def test_powershell_rules_accept_safe_code(code):
    assert not [r for r in _hits("PowerShell", code) if r.startswith("sec-ps")]


# --- 6. printed keys ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", [
    "print(api_key)",
    'print("key:", settings.API_KEY)',
    'logger.info("token %s", access_token)',
    'self.logger.debug(f"signing in with {user} {self.password}")',
    'log.warning("x {}".format(client_secret))',
    "print(str(token))",
    'print(f"{secret!r}")',
    "console.log('auth', authToken)",
    "console.log(`pw ${user.password}`)",
    "System.out.println(privateKey);",
    "print(len(items), password)",
])
def test_a_printed_secret_is_high(code):
    assert _hits("Python", code)["sec-log-000"] == Severity.HIGH


@pytest.mark.parametrize("code", [
    'print("Enter your password")', "print(token_count)", "print(len(token))", "print(mask(api_key))",
    'log.info("signed in", has_token=bool(token))', "print(password is None)", 'logger.info("the token: expired")',
    "print(tokens)", "print(max_tokens)", 'print("a") or check(password)', "print(token.type)", 'log.info(f"{user} token")',
    "blueprint(password)", "console.log({ token: mask(token) })",
])
def test_other_output_is_not_a_printed_secret(code):
    assert "sec-log-000" not in _hits("Python", code)


def test_a_printed_secret_has_its_own_weakness(tmp_path):
    _write(tmp_path, {"a.py": "print(api_key)\n"})
    [issue] = [i for i in all_issues(_scan(tmp_path)) if i.rule_id == "sec-log-000"]
    assert (issue.weakness, issue.cwe) == ("secret-in-log", "CWE-532")
    assert any(ref.startswith("A09:2021") for ref in issue.compliance_refs)


def test_new_rules_finish_on_a_minified_line():
    code = 'print(' + 'a.b(c,"d"),{e:f},' * 30_000 + 'log(x)'
    names = {r.id for r in rules_store.get_all_rules() if r.id.startswith(("sec-tmpl", "sec-ps", "sec-log", "owasp-021"))}
    from app.services.scanner_common import track_file_scan
    for language in ("JavaScript", "HTML", "PowerShell"):
        with track_file_scan() as status:
            scan_rules("f", language, code)
        assert not names & set(status.unfinished_rules)


# --- 7. import context ---------------------------------------------------------------------------


@pytest.mark.parametrize("spec, target", [
    ("./user.service", "user.service.ts"), ("./user", "user.ts"), ("./user.js", "user.ts"), ("./plain.js", "plain.js"),
    ("./lib", "lib/index.ts"), (".", "index.ts"),
])
def test_imports_lead_to_the_right_file(tmp_path, spec, target):
    _write(tmp_path, {n: "x" for n in ("user.ts", "user.service.ts", "plain.js", "lib/index.ts", "index.ts")})
    assert context.resolve_import(tmp_path, tmp_path / "main.ts", spec, "TypeScript") == tmp_path / target


def test_relative_python_imports_are_kept(tmp_path):
    _write(tmp_path, {"pkg/sub/main.py": "from .logging import x\nfrom .. import json\nimport logging\n",
                      "pkg/sub/logging.py": "x = 1\n", "pkg/json.py": "x = 1\n"})
    main = tmp_path / "pkg/sub/main.py"
    specs = context.extract_python_imports(main.read_text())
    assert [context.resolve_import(tmp_path, main, s, "Python") for s in specs] == [
        tmp_path / "pkg/sub/logging.py", tmp_path / "pkg/json.py"]


# --- comparing with a scan from before these changes -------------------------------------------


def test_a_comparison_explains_what_clarix_changed(tmp_path):
    _write(tmp_path, {"a.py": "os.system(cmd)\n"})
    before = _scan(tmp_path)
    _write(tmp_path, {"b.vue": KEY, "c.py": KEY})
    after = _scan(tmp_path)
    assert compare(before, after).notes == []
    for key in ("rules_version", "severity_policy", "file_types"):
        assert before.metadata.pop(key)
    result = compare(before, after)
    assert {f.issue.file: f.reason for f in result.new} == {
        "b.vue": "It may not be new. This file type was not scanned before.", "c.py": ""}
    assert any("rules" in n for n in result.notes) and any("severity" in n for n in result.notes)


def test_a_changed_rule_changes_the_rules_version(tmp_path):
    from app.core.models import SecurityRuleUpdate
    _write(tmp_path, {"a.py": "x = 1\n"})
    before = _scan(tmp_path)
    rules_store.update_rule("sec-danger-000", SecurityRuleUpdate(severity=Severity.LOW))
    assert _scan(tmp_path).metadata["rules_version"] != before.metadata["rules_version"]


def test_every_type_has_a_language():
    assert set(file_utils.LANGUAGE_MAP) >= file_utils.CODE_EXTENSIONS - {".m", ".mm"}
