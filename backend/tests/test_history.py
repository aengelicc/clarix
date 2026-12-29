"""The history of a project: nothing disappears, and what was decided or fixed stays traceable."""
import json
import re
import sqlite3
import subprocess
import time
from datetime import UTC, date, datetime, timedelta
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from app.core.config import settings
from app.core.models import AnalyzeRequest, SecurityRuleUpdate
from app.main import app
from app.services import database, decisions, fp_store, history, lifetime, projects, rules_store, scans
from app.services import report_content as rc
from app.services.compare import compare, load_report
from app.services.git_info import read_checkout, remote_key
from app.services.history import DecisionInput, HistoryError
from app.services.lifetime import build_lifetime
from app.services.lifetime_report import render
from clarix_cli.cli import main

SHELL = "import subprocess\nsubprocess.Popen(cmd, shell=True)\n"
EVAL = "result = eval(data)\n"
SQL = 'cursor.execute("SELECT * FROM t WHERE id = " + user_id)\n'
SECRET = 'KEY = "AKIAQ3EGRZ7PLM5TBNXA"\n'


@pytest.fixture(autouse=True)
def _settings(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("state") / "marks.json"))
    for name in ("api_secret_token", "allowed_local_paths", "anthropic_api_key", "openai_api_key"):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "scanners", "none")


@pytest.fixture
def client():
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n")
    return root


def _scan(source, label=None) -> str:
    scan_id = scans.start(AnalyzeRequest(source=str(source), analysis_mode="static", label=label))
    _wait(scan_id)
    return scan_id


def _wait(scan_id) -> None:
    deadline = time.time() + 20
    while scan_id in scans._jobs:
        assert time.time() < deadline
        time.sleep(0.01)
    assert scans.get(scan_id).status == "completed", scans.get(scan_id).error


def _words(document) -> str:
    return "\n".join(b.text for b in document.blocks if isinstance(b, rc.Para))


def _project(scan_id) -> str:
    return scans.get(scan_id).project_id


def _only(project_id, file="a.py"):
    [f] = [f for f in build_lifetime(project_id).findings if f.file == file]
    return f


def _events(finding) -> list[str]:
    return [e.event for e in finding.events]


def _decision(kind, **extra) -> DecisionInput:
    return DecisionInput(decision=kind, reason="Checked by hand", person="Robin", **extra)


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                   check=True, capture_output=True)


# --- the ledger -----------------------------------------------------------------------


def test_an_unproven_finding_stays_open_until_a_scan_settles_it(repo, monkeypatch):
    (repo / "a.py").write_text(SHELL)
    ids = []
    for scanners in ("bandit", "none", "none", "bandit"):
        monkeypatch.setattr(settings, "scanners", scanners)
        ids.append(_scan(repo))
    life = build_lifetime(_project(ids[0]))
    assert [sum(s.open.values()) for s in life.scans] == [1, 1, 1, 1]
    assert [s.unconfirmed for s in life.scans] == [0, 1, 1, 0]
    [finding] = life.findings
    assert finding.first_seen == life.scans[0].at and finding.last_seen == life.scans[3].at
    assert finding.state == "open" and life.summary.unconfirmed == 0
    assert life.scans[1].checked_less == ["Bandit did not run"] and not life.scans[3].checked_less


def test_fixed_returned_and_fixed_again(repo):
    for text in (EVAL, "x = 2\n", EVAL, "x = 3\n"):
        (repo / "a.py").write_text(text)
        scan = _scan(repo)
    life = build_lifetime(_project(scan))
    [finding] = life.findings
    assert _events(finding) == ["opened", "fixed", "reopened", "fixed"]
    assert finding.state == "fixed" and finding.times_reopened == 1
    assert life.summary.fixed == 1 and life.summary.reopened == 1
    assert len(life.remediations) == 2 and life.remediations[1].came_back
    assert "without a finding" in life.remediations[0].proof


def test_a_different_problem_does_not_reopen_a_fixed_one(repo):
    for text in (EVAL, "x = 2\n", "other = eval(second)\n"):
        (repo / "a.py").write_text(text)
        scan = _scan(repo)
    assert sorted(f.state for f in build_lifetime(_project(scan)).findings) == ["fixed", "open"]


def test_a_fix_from_long_ago_is_still_in_the_report(repo):
    (repo / "a.py").write_text(EVAL)
    _scan(repo)
    (repo / "a.py").unlink()
    for _ in range(3):
        scan = _scan(repo)
    [fix] = build_lifetime(_project(scan)).remediations
    assert fix.proof == "The file was deleted." and fix.first_seen < fix.fixed_at


def test_a_renamed_file_keeps_its_findings_also_when_a_scan_in_between_missed_them(repo, monkeypatch):
    (repo / "a.py").write_text(SHELL)
    monkeypatch.setattr(settings, "scanners", "bandit")
    _scan(repo)
    (repo / "a.py").rename(repo / "b.py")
    monkeypatch.setattr(settings, "scanners", "none")
    between = _scan(repo)
    [finding] = build_lifetime(_project(between)).findings
    assert finding.state == "unconfirmed" and "moved from a.py to b.py" in finding.note
    monkeypatch.setattr(settings, "scanners", "bandit")
    [finding] = build_lifetime(_project(_scan(repo))).findings
    assert (finding.file, finding.state) == ("b.py", "open")


def test_a_rule_that_changed_does_not_fix_anything(repo):
    (repo / "a.py").write_text(EVAL)
    project = _project(_scan(repo))
    f = _only(project)
    for rule in [f.rule, *f.also_found_by]:
        rules_store.update_rule(rule, SecurityRuleUpdate(enabled=False))
    _scan(repo)
    _scan(repo)
    assert _only(project).state == "unconfirmed"


def test_a_scanner_that_once_reported_it_has_to_look_again(repo, monkeypatch):
    (repo / "a.py").write_text(SQL)
    for scanners, text in (("bandit", SQL), ("none", SQL), ("none", "x = 1\n")):
        monkeypatch.setattr(settings, "scanners", scanners)
        (repo / "a.py").write_text(text)
        scan = _scan(repo)
    f = _only(_project(scan))
    assert (f.state, f.note) == ("unconfirmed", "Bandit did not run.")
    monkeypatch.setattr(settings, "scanners", "bandit")
    _scan(repo)
    f = _only(_project(scan))
    assert f.state == "fixed" and "bandit:" in f.events[-1].reason


def test_the_ledger_and_the_report_agree(repo):
    (repo / "a.py").write_text(EVAL + SQL)
    (repo / "b.py").write_text(EVAL)
    project = _project(_scan(repo))
    history.decide(project, _only(project, "b.py").id, _decision("not_applicable"))
    (repo / "a.py").write_text(SQL)
    _scan(repo)
    assert {f.id: f.state for f in history.read_findings(project)} == {f.id: f.state for f in build_lifetime(project).findings}


def test_the_word_and_pdf_reports_count_like_the_project(repo, client, monkeypatch):
    for name, text in {"a.py": EVAL, "b.py": EVAL, "gone.py": EVAL, "later.py": SHELL, "risk.py": EVAL}.items():
        (repo / name).write_text(text)
    monkeypatch.setattr(settings, "scanners", "bandit")
    first = _scan(repo)
    project = _project(first)
    monkeypatch.setattr(settings, "scanners", "none")
    (repo / "gone.py").unlink()
    between = _scan(repo)
    (repo / "a.py").write_text("x = 1\n")
    (repo / "new.py").write_text(EVAL)
    last = _scan(repo)
    risk = next(f for f in build_lifetime(project).findings if f.file == "risk.py" and f.state == "open")
    history.decide(project, risk.id, _decision("not_applicable"))
    scans.delete(between)  # its history stays

    old, new = (load_report(scans.get_report(i)) for i in (first, last))
    state = lifetime.state_after(last)
    [listed] = lifetime.list_projects()
    life = build_lifetime(project)
    assert len(state.open) + len(state.earlier) == listed.open == life.summary.open
    assert len(state.all_fixed) == life.summary.fixed and len(state.fixed) == life.scans[-1].fixed
    text = _words(rc.build_document(new, compare(old, new), project=state))
    assert f"The whole project has {listed.open} open findings, {life.summary.open_by_severity['critical']} of them critical" in text and "1 finding of this scan is not in that total" in text
    assert f"Over all scans, {life.summary.fixed} are fixed." in text
    pdf = client.get(f"/api/scans/{last}/audit-report", params={"format": "pdf"}).content
    front = " ".join((PdfReader(BytesIO(pdf)).pages[0].extract_text() or "").split())
    assert f"The whole project has {listed.open} open findings" in front

    # Without the history it says what it compares, and an older scan does not get the numbers of today.
    assert "These numbers compare two scans only." in _words(rc.build_document(new, compare(old, new)))
    assert lifetime.state_after(first) is None


def test_a_comparison_knows_of_a_file_deleted_before_the_scan_in_between(repo):
    (repo / "a.py").write_text(EVAL)
    first = _scan(repo)
    (repo / "a.py").unlink()
    _scan(repo)
    changes = compare(*(load_report(scans.get_report(i)) for i in (first, _scan(repo))))
    assert changes.fixed and not changes.unconfirmed


def test_a_continued_scan_counts_as_one(repo):
    for name in ("a.py", "b.py", "c.py"):
        (repo / name).write_text(EVAL)
    _scan(repo)
    (repo / "a.py").unlink()
    last = _scan(repo)
    (repo / "b.py").unlink()
    scans.resume(last, AnalyzeRequest(source=str(repo), analysis_mode="static"))
    _wait(last)
    state = lifetime.state_after(last)
    assert {f.issue.file for f in state.fixed} == {"a.py", "b.py"} and not state.earlier


def test_counts_leave_out_tests_and_speed_but_say_so(repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_a.py").write_text(EVAL)
    life = build_lifetime(_project(_scan(repo)))
    assert life.summary.open == 0 and life.summary.open_elsewhere == 1


# --- decisions ---------------------------------------------------------------------------


def test_an_accepted_risk_opens_again_after_its_end_date(repo):
    (repo / "a.py").write_text(EVAL)
    project = _project(_scan(repo))
    finding = _only(project)
    today = datetime.now(UTC).date()
    for bad in ({}, {"owner": "Kim"}, {"owner": "Kim", "until": today - timedelta(days=1)}):
        with pytest.raises(HistoryError):
            history.decide(project, finding.id, _decision("accepted_risk", **bad))
    history.decide(project, finding.id, _decision("accepted_risk", owner="Kim", until=today + timedelta(days=5)))
    _scan(repo)
    life = build_lifetime(project)
    assert life.summary.accepted_risk == 1 and life.summary.open == 0
    assert life.decided[0].decision.owner == "Kim"
    with database.connect() as db:  # as if the days had passed
        db.execute("UPDATE finding_events SET until = ? WHERE event = 'accepted_risk'", ((today - timedelta(days=1)).isoformat(),))
        db.execute("UPDATE findings SET details = json_set(details, '$.until', ?)", ((today - timedelta(days=1)).isoformat(),))
    life = build_lifetime(project)
    assert life.summary.open == 1 and life.decided[0].expired
    assert lifetime.list_projects()[0].open == 1
    _scan(repo)
    assert _events(_only(project)) == ["opened", "accepted_risk", "reopened"]


def test_a_decision_is_about_the_code_as_it_was(repo):
    (repo / "a.py").write_text(EVAL)
    project = _project(_scan(repo))
    history.decide(project, _only(project).id, _decision("not_applicable"))
    (repo / "a.py").write_text("# moved down\n" + EVAL)
    _scan(repo)
    assert _only(project).state == "not_applicable"
    (repo / "a.py").write_text("result = eval(request.args['x'])\n")
    _scan(repo)
    assert _only(project).state == "open"
    assert "changed after the decision" in _only(project).events[-1].reason


def test_a_false_positive_in_the_history_is_left_out_of_scans_and_can_be_taken_back(repo):
    (repo / "a.py").write_text(EVAL)
    first = _scan(repo)
    project = _project(first)
    history.decide(project, _only(project).id, _decision("false_positive"))
    [mark] = fp_store.list_marks(projects.keys(project))
    assert mark["scope"] == "line" and mark["marked_by"] == "Robin"
    second = json.loads(scans.get_report(_scan(repo)))
    assert not second["security_findings"] and second["coverage"]["findings_suppressed"] == 1
    assert _only(project).state == "false_positive" and _events(_only(project)) == ["opened", "false_positive"]
    history.decide(project, _only(project).id, _decision("reopened"))
    assert not fp_store.list_marks(projects.keys(project))
    _scan(repo)
    assert _only(project).state == "open"


def test_marks_made_on_the_report_show_in_the_history_at_once(repo, client):
    (repo / "a.py").write_text(EVAL)
    scan = _scan(repo)
    [issue] = json.loads(scans.get_report(scan))["security_findings"]
    mark = client.post(f"/api/scans/{scan}/false-positives", json={
        "file": "a.py", "rule_id": issue["rule_id"], "description": issue["description"], "reason": "Constant"}).json()
    f = _only(_project(scan))
    assert f.state == "false_positive" and f.decision.reason == "Constant"
    # A new problem in the same file is not covered.
    (repo / "a.py").write_text(EVAL + "again = eval(second)\n")
    _scan(repo)
    assert sorted(x.state for x in build_lifetime(_project(scan)).findings) == ["false_positive", "open"]
    client.delete(f"/api/fp-marks/{mark['id']}")
    assert build_lifetime(_project(scan)).summary.open == 2


def test_a_person_can_only_confirm_a_fix_that_no_scan_contradicts(repo, monkeypatch):
    (repo / "a.py").write_text(SHELL)
    monkeypatch.setattr(settings, "scanners", "bandit")
    project = _project(_scan(repo))
    with pytest.raises(HistoryError, match="still found it"):
        history.decide(project, _only(project).id, _decision("fixed"))
    monkeypatch.setattr(settings, "scanners", "none")
    _scan(repo)
    history.decide(project, _only(project).id, _decision("fixed"))
    assert "Confirmed by Robin" in build_lifetime(project).remediations[0].proof
    monkeypatch.setattr(settings, "scanners", "bandit")
    _scan(repo)
    assert _events(_only(project)) == ["opened", "unconfirmed", "fixed", "reopened"]


def test_no_secret_reaches_the_history(repo):
    (repo / "a.py").write_text(SECRET)
    scan = _scan(repo)
    project = _project(scan)
    finding = _only(project)
    history.decide(project, finding.id, DecisionInput(decision="note", reason=f"It is {SECRET}", person="Robin"))
    # Nothing recognises this one secret later, so it is not left out of scans.
    history.decide(project, finding.id, _decision("false_positive"))
    assert not fp_store.list_marks(projects.keys(project))
    _scan(repo)
    assert _only(project).state == "false_positive"
    life = build_lifetime(project)
    with database.connect() as db:
        stored = [history.read_evidence(r["evidence"]).model_dump_json() for r in db.execute("SELECT evidence FROM history_scans")]
    everything = "".join([*stored, *(render(life, f).decode("utf-8", "replace") for f in ("html", "csv", "json"))])
    everything += "".join(p.read_bytes().decode("latin-1") for p in database.data_dir().iterdir() if p.is_file())
    assert "AKIAQ3EGRZ7PLM5TBNXA" not in everything


def test_an_ai_finding_that_quotes_a_secret_is_cleaned():
    assert "AKIAQ3EGRZ7PLM5TBNXA" not in history.redact('The file has KEY = "AKIAQ3EGRZ7PLM5TBNXA" in it')


# --- projects --------------------------------------------------------------------------------


@pytest.mark.parametrize("url, key", [
    ("https://github.com/Ann/App.git", "https://github.com/ann/app"),
    ("https://ann:token@github.com/ann/app/", "https://github.com/ann/app"),
    ("git@github.com:ann/app.git", "https://github.com/ann/app"),
    ("ssh://git@github.com:22/ann/app", "https://github.com/ann/app"),
    ("https://git.example.com:8443/a/b", "https://git.example.com:8443/a/b"),
    ("C:\\code\\app", None), ("/srv/app.git", None), ("file:///srv/app", None), ("", None), ("https://[bad", None),
])
def test_one_name_for_a_repository(url, key):
    assert remote_key(url) == key


def test_the_same_folder_is_one_project(repo):
    first, second = _scan(repo), _scan(f"{repo}/")
    assert _project(first) == _project(second) and scans.previous_id(second) == first


def test_a_checkout_belongs_to_its_address_but_a_folder_in_it_does_not(repo):
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", "git@github.com:ann/app.git")
    (repo / "part").mkdir()
    (repo / "part" / "a.py").write_text(EVAL)
    by_address = projects.for_source("https://github.com/ann/app")
    assert projects.for_source(str(repo)) == by_address
    assert projects.for_source(str(repo / "part")) != by_address


def test_histories_are_only_joined_when_asked(repo, client):
    (repo / "a.py").write_text(EVAL)
    folder = _project(_scan(repo))
    finding = _only(folder)
    history.decide(folder, finding.id, _decision("not_applicable"))
    by_address = projects.for_source("https://github.com/ann/app")
    report = history.load_report(scans.get_report(scans.list_all()[0].id))
    report.generated_at = (datetime.fromisoformat(report.generated_at) - timedelta(days=3)).isoformat()
    scans.store(report, AnalyzeRequest(source="https://github.com/ann/app"), by_address)
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", "https://github.com/ann/app.git")
    assert _project(_scan(repo)) == folder  # it had a history of its own
    listed = {p["id"]: p for p in client.get("/api/projects").json()}
    assert listed[folder]["same_as"] == by_address and listed[by_address]["same_as"] is None

    assert client.post(f"/api/projects/{by_address}/join", json={"other_id": folder}).status_code == 204
    life = build_lifetime(by_address)
    [joined] = life.findings
    assert joined.first_seen == life.scans[0].at and len(life.scans) == 3
    assert joined.state == "not_applicable" and joined.decision.person == "Robin"
    assert client.get(f"/api/projects/{folder}/history").status_code == 404
    assert _project(_scan(repo)) == by_address
    assert client.post(f"/api/projects/{by_address}/join", json={"other_id": by_address}).status_code == 400


def test_a_folder_that_now_holds_another_repository_starts_a_new_project(repo):
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", "https://github.com/ann/one")
    first = projects.for_source(str(repo))
    _git(repo, "remote", "set-url", "origin", "https://github.com/ann/two")
    second = projects.for_source(str(repo))
    assert first != second and projects.for_source(str(repo)) == second


def test_a_checkout_records_its_state_and_runs_nothing(repo, tmp_path):
    ran = tmp_path / "ran"
    _git(repo, "init", "-b", "main")
    (repo / ".gitattributes").write_text("*.py filter=evil\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "x")
    assert not read_checkout(repo).uncommitted
    _git(repo, "config", "filter.evil.clean", f"touch '{ran}'; cat")
    _git(repo, "config", "filter.evil.required", "true")
    _git(repo, "config", "core.fsmonitor", f"touch '{ran}'")
    (repo / ".git" / "hooks").mkdir(exist_ok=True)
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.write_text(f"#!/bin/sh\ntouch '{ran}'\n")
    hook.chmod(0o755)
    (repo / "ok.py").write_text("x = 2\n")
    state = read_checkout(repo)
    assert state.uncommitted and state.branch == "main" and re.fullmatch(r"[0-9a-f]{40}", state.commit)
    assert not ran.exists()
    report = json.loads(scans.get_report(_scan(repo)))
    assert report["metadata"]["commit"] == state.commit and report["metadata"]["uncommitted_changes"] is True
    assert not ran.exists()


def test_deleting_a_scan_keeps_the_history_and_deleting_the_project_does_not(repo, client):
    (repo / "a.py").write_text(EVAL)
    scan = _scan(repo)
    project = _project(scan)
    assert client.delete(f"/api/scans/{scan}").status_code == 204
    life = client.get(f"/api/projects/{project}/history").json()
    assert len(life["findings"]) == 1 and life["scans"][0]["has_report"] is False
    (repo / "a.py").write_text("x = 1\n")
    assert _project(_scan(repo)) == project and _only(project).state == "fixed"
    assert client.delete(f"/api/projects/{project}").status_code == 204
    with database.connect() as db:
        for table in ("projects", "project_keys", "scans", "history_scans", "findings", "finding_events"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0


def test_the_project_routes(repo, client):
    (repo / "a.py").write_text(EVAL)
    project = _project(_scan(repo))
    base = f"/api/projects/{project}"
    assert client.patch(base, json={"name": "Portal"}).status_code == 204
    assert client.patch(base, json={"name": " "}).status_code == 422
    row = client.get(f"{base}/history").json()["scans"][0]["id"]
    assert client.put(f"{base}/scans/{row}/label", json={"label": "v1"}).status_code == 204
    assert client.get("/api/scans").json()[0]["label"] == "v1"
    assert client.put(f"{base}/scans/999/label", json={"label": "v1"}).status_code == 404
    life = client.get(f"{base}/history").json()
    assert life["project"] == "Portal" and life["scans"][0]["label"] == "v1"
    decide = f"{base}/findings/{life['findings'][0]['id']}/decisions"
    assert client.post(decide, json={"decision": "accepted_risk", "reason": "r", "person": "p"}).status_code == 400
    assert client.post(decide, json={"decision": "not_applicable", "reason": "r", "person": "p"}).status_code == 204
    for kind, start in (("html", b"<!DOCTYPE"), ("csv", b"\xef\xbb\xbffile,"), ("json", b"{"), ("docx", b"PK")):
        page = client.get(f"{base}/report", params={"format": kind})
        assert page.status_code == 200 and page.content.startswith(start)
        assert f'filename="clarix-lifetime-Portal.{kind}"' in page.headers["content-disposition"]
    assert client.get(f"{base}/report", params={"start": "v9"}).status_code == 400
    assert client.get("/api/projects/none/history").status_code == 404


# --- older data -------------------------------------------------------------------------------------


# The tables as they were before the database had a version.
_OLD_TABLES = """
CREATE TABLE scans (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, status TEXT NOT NULL,
    request TEXT NOT NULL, repo_name TEXT, error TEXT, ai_unfinished INTEGER NOT NULL DEFAULT 0, report TEXT);
CREATE TABLE plans (scan_id TEXT NOT NULL, framework TEXT NOT NULL, plan TEXT NOT NULL, PRIMARY KEY (scan_id, framework));
CREATE TABLE load_tests (id TEXT PRIMARY KEY, source TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL,
    request TEXT NOT NULL, error TEXT, result TEXT);
CREATE TABLE ai_replies (key TEXT PRIMARY KEY, expires_at REAL NOT NULL, reply TEXT NOT NULL);
"""


def _make_old_database(folder: Path, rows: list) -> None:
    db = sqlite3.connect(folder / "clarix.db")
    db.executescript(_OLD_TABLES)
    db.executemany("INSERT INTO scans (id, created_at, updated_at, status, request, repo_name, report) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    db.commit()
    db.close()


def test_a_database_from_the_version_before_is_copied_and_upgraded(repo, tmp_path, monkeypatch):
    (repo / "a.py").write_text(EVAL)
    first = _scan(repo)
    (repo / "a.py").write_text("x = 1\n")
    second = _scan(repo)
    rows = []
    with database.connect() as db:
        for r in db.execute("SELECT * FROM scans ORDER BY rowid"):
            request = json.loads(r["request"])
            request.pop("label")
            if r["id"] == second:
                request["source"] += "/"
            rows.append((r["id"], r["created_at"], r["updated_at"], r["status"], json.dumps(request), r["repo_name"], r["report"]))
    rows.append(("no-report", rows[0][1], rows[0][1], "failed", rows[0][4], None, None))
    rows.append(("too-old", rows[0][1], rows[0][1], "completed", rows[0][4], "x", '{"repo_name": "x", "source_type": "local"}'))
    folder = tmp_path / "old"
    folder.mkdir()
    _make_old_database(folder, rows)
    monkeypatch.setattr(settings, "data_dir", str(folder))

    assert {s.id for s in scans.list_all()} == {first, second, "no-report", "too-old"}
    [copy] = folder.glob("clarix-before-*.db")
    assert copy.stat().st_mode & 0o077 == 0
    old = sqlite3.connect(copy)
    assert old.execute("SELECT count(*) FROM scans").fetchone()[0] == 4 and old.execute("PRAGMA user_version").fetchone()[0] == 0
    old.close()

    project = _project(first)
    assert _project(second) == project
    life = build_lifetime(project)
    assert _events(life.findings[0]) == ["opened", "fixed"] and len(life.not_included) == 1
    again = build_lifetime(project)
    assert again.model_dump(exclude={"generated_at"}) == life.model_dump(exclude={"generated_at"})
    assert len(list(folder.glob("clarix-before-*.db"))) == 1


def test_scans_that_an_older_version_added_later_join_the_history(repo):
    (repo / "a.py").write_text(EVAL)
    first, second = _scan(repo), _scan(repo)
    project = _project(first)
    with database.connect() as db:  # what the older version leaves out
        db.execute("UPDATE scans SET project_id = NULL, history_status = NULL WHERE id = ?", (second,))
        db.execute("DELETE FROM history_scans WHERE scan_id = ?", (second,))
    database.take_ownership()
    database.release_ownership()
    assert {s.project_id for s in scans.list_all()} == {project}
    assert len(build_lifetime(project).scans) == 2


def test_a_failed_upgrade_changes_nothing(tmp_path, monkeypatch):
    _make_old_database(tmp_path, [])
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(database, "_UPGRADES", [*database._UPGRADES, lambda db: db.execute("nonsense")])
    with pytest.raises(sqlite3.OperationalError):
        scans.list_all()
    db = sqlite3.connect(tmp_path / "clarix.db")
    assert db.execute("PRAGMA user_version").fetchone()[0] == 0
    assert not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'projects'").fetchone()
    db.close()


def test_a_database_from_a_newer_version_is_refused(repo):
    with database.connect() as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(database.StoreError, match="newer version"):
        scans.list_all()


def test_the_report_is_kept_when_the_history_fails(repo, monkeypatch):
    (repo / "a.py").write_text(EVAL)
    monkeypatch.setattr(history, "record", lambda *a, **k: 1 / 0)
    scan = _scan(repo)
    assert scans.get(scan).has_report
    monkeypatch.undo()
    monkeypatch.setattr(settings, "scanners", "none")


# --- the command line ----------------------------------------------------------------------------------


def _json_report(repo, path, *extra) -> dict:
    main(["scan", str(repo), "--format", "json", "-o", str(path), *extra])
    return json.loads(path.read_text(encoding="utf-8"))


def test_save_history_and_report(repo, tmp_path, capsys):
    _git(repo, "init", "-b", "main")
    (repo / "a.py").write_text(EVAL)
    assert main(["scan", str(repo), "--label", "v1"]) == 2
    main(["scan", str(repo), "--save", "--label", "v1", "--severity-threshold", "critical"])
    (repo / "a.py").write_text("x = 1\n")
    main(["scan", str(repo), "--save", "--label", "v2"])
    capsys.readouterr()
    assert main(["history"]) == 0
    assert "2 scans" in capsys.readouterr().out
    assert main(["history", "repo"]) == 0
    out = capsys.readouterr().out
    assert "repo: 0 open (none), 1 fixed" in out and "v2" in out
    assert main(["history", str(repo)]) == 0
    assert main(["history", "nope"]) == 2
    page = tmp_path / "life.html"
    assert main(["report", "repo", "--lifetime", "-o", str(page)]) == 0
    assert "Remediations" in page.read_text(encoding="utf-8") and "compliant" not in page.read_text(encoding="utf-8").lower()
    assert main(["report", "repo", "--format", "docx"]) == 2
    capsys.readouterr()
    assert main(["report", "repo", "--from", "v1", "--to", "v2", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["period"] == "From v1 to v2"
    assert len(scans.list_all()) == 2


def test_an_older_report_can_be_added_later(repo, tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    (repo / "a.py").write_text(EVAL + SQL)
    _json_report(repo, old)
    (repo / "a.py").write_text(SQL)
    _json_report(repo, new, "--baseline", str(old))
    assert main(["import", str(new), "--project", "Portal"]) == 0
    project = projects.find("portal")
    kept = _only(project)
    history.decide(project, kept.id, _decision("not_applicable"))
    assert main(["import", str(old), "--project", "Portal", "--label", "v1"]) == 0
    assert "Nothing changed" not in capsys.readouterr().out
    assert main(["import", str(old), "--project", "Portal"]) == 0
    assert "Nothing changed" in capsys.readouterr().out
    life = build_lifetime(project)
    assert [s.label for s in life.scans] == ["v1", None]
    states = {f.id: f for f in life.findings}
    assert states.pop(kept.id).state == "not_applicable"
    [other] = states.values()
    assert _events(other) == ["opened", "fixed"]
    assert life.scans[0].opened == 2


def test_a_report_with_only_the_worst_findings_does_not_fix_the_others(repo, tmp_path):
    (repo / "a.py").write_text(EVAL)
    everything, worst = tmp_path / "all.json", tmp_path / "worst.json"
    _json_report(repo, everything)
    _json_report(repo, worst, "-t", "critical")
    for file in (everything, worst):
        main(["import", str(file), "--project", "Portal"])
    f = _only(projects.find("Portal"))
    assert f.state == "unconfirmed" and "from critical severity up" in f.note


def test_a_report_that_cannot_be_used_makes_no_project(tmp_path, capsys):
    file = tmp_path / "x.json"
    file.write_text('{"repo_name": "x", "source_type": "local"}')
    assert main(["import", str(file), "--project", "Portal"]) == 2
    assert "did not record" in capsys.readouterr().err and not lifetime.list_projects()


def test_an_imported_report_cannot_be_scanned_again(repo, tmp_path, client):
    file = tmp_path / "r.json"
    _json_report(repo, file)
    main(["import", str(file), "--project", "Portal"])
    [scan] = client.get("/api/scans").json()
    answer = client.post(f"/api/scans/{scan['id']}/rescan", json={})
    assert answer.status_code == 400 and "added from a file" in answer.json()["detail"]


def test_decisions_are_shown_first_and_never_guessed(repo, tmp_path, capsys):
    (repo / "a.py").write_text("a = eval(one)\nb = eval(two)\n")
    (repo / "b.py").write_text(EVAL)
    (repo / "c.py").write_text(SQL)
    project = _project(_scan(repo))
    rule = _only(project, "b.py").rule
    until = (datetime.now(UTC).date() + timedelta(days=30)).isoformat()
    file = tmp_path / "d.csv"
    file.write_text(
        "File,Line,Rule,Description,Decision,Reason,Decided_by,Date,Owner,Until\n"
        f"a.py,2,{rule},,False positive,Constant,Kim,2026-01-05,,\n"
        f"a.py,,{rule},,not_applicable,Which one,Kim,,,\n"
        f"b.py,9,{rule},,not_applicable,Wrong line,Kim,,,\n"
        f"b.py,1,{rule},,accepted_risk,Internal tool,Kim,,,\n"
        f"b.py,1,{rule},,accepted_risk,Internal tool,Kim,,Lee,{until}\n"
        f"c.py,1,,,note,No rule,Kim,,,\n"
        f"b.py,1,{rule},,maybe,x,Kim,,,\n"
        "c.py,1,,,,,,,,\n", encoding="utf-8")
    assert main(["decisions", "import", str(file), "--project", "repo"]) == 0
    out = capsys.readouterr().out
    assert "2 would be recorded" in out and "5 not used" in out and "Nothing was changed" in out
    assert "2 findings match" in out and "needs an owner" in out and "No finding matches" in out
    assert build_lifetime(project).summary.open == 4
    assert main(["decisions", "import", str(file), "--project", "repo", "--apply"]) == 0
    life = build_lifetime(project)
    assert life.summary.false_positive == 1 and life.summary.accepted_risk == 1
    assert {f.decision.decided_on for f in life.decided if f.state == "false_positive"} == {"2026-01-05"}
    capsys.readouterr()
    main(["decisions", "import", str(file), "--project", "repo", "--apply"])
    assert "Recorded 0." in capsys.readouterr().out


def test_the_csv_report_can_be_filled_in_and_read_back(repo):
    (repo / "a.py").write_text(EVAL)
    (repo / "=b.py").write_text(EVAL)
    project = _project(_scan(repo))
    text = render(build_lifetime(project), "csv").decode("utf-8-sig")
    assert "\n'=b.py," in text
    assert not decisions.read_csv(project, text).matched  # nothing is decided yet
    found = decisions.read_csv(project, text.replace(",,,,,,,open,", ",not_applicable,Not used,Kim,,,,open,"))
    assert len(found.matched) == 2 and not found.unmatched
    assert decisions.apply(project, found) == 2
    again = decisions.read_csv(project, render(build_lifetime(project), "csv").decode("utf-8-sig"))
    assert len(again.known) == 2 and not again.matched and not again.unmatched


# --- the lifetime report ----------------------------------------------------------------------------------


def _shift(scan_id: str, days: int) -> str:
    """Move a stored scan into the past, before the history has seen it."""
    with database.connect() as db:
        report = json.loads(db.execute("SELECT report FROM scans WHERE id = ?", (scan_id,)).fetchone()[0])
        report["generated_at"] = (datetime(2026, 1, 1, 12, tzinfo=UTC) + timedelta(days=days)).isoformat()
        db.execute("UPDATE scans SET report = ?, history_status = NULL WHERE id = ?", (json.dumps(report), scan_id))
    return scan_id


@pytest.fixture
def three_scans(repo):
    """Found on day 0 and 10, fixed on day 10 and 30."""
    states = [(0, EVAL + SQL), (10, SQL + "again = eval(two)\n"), (30, SQL)]
    ids = []
    for n, (_, text) in enumerate(states):
        (repo / "a.py").write_text(text)
        ids.append(_scan(repo, label=f"v{n}"))
    project = _project(ids[0])
    with database.connect() as db:
        for table in ("finding_events", "findings", "history_scans"):
            db.execute(f"DELETE FROM {table}")
    for scan, (day, _) in zip(ids, states, strict=True):
        _shift(scan, day)
    return project


def test_a_period_by_date_or_label(three_scans):
    life = build_lifetime(three_scans)
    # The edited eval is taken for the same finding, so it has one history.
    assert life.summary.found == 2 and life.summary.fixed == 1 and life.summary.open == 1
    assert [f.days_open for f in life.remediations] == [30]
    assert life.days_to_fix[0].median_days == 30
    early = build_lifetime(three_scans, end="2026-01-15")
    assert early.summary.open == 2 and not early.remediations and len(early.scans) == 2
    assert early.oldest_open[0].days_open == 14
    by_label = build_lifetime(three_scans, start="v1", end="v2")
    assert len(by_label.remediations) == 1 and [s.label for s in by_label.scans] == ["v1", "v2"]
    assert by_label.summary.found == 0
    last_day = build_lifetime(three_scans, start="2026-01-31", end="2026-01-31")
    assert len(last_day.remediations) == 1
    for bad in (("v9", None), ("2026-02-01", "2026-01-01")):
        with pytest.raises(HistoryError):
            build_lifetime(three_scans, *bad)


def test_the_report_escapes_code_and_never_says_compliant(three_scans):
    life = build_lifetime(three_scans)
    for f in (life.remediations[0], life.oldest_open[0]):
        f.description, f.file = "<script>alert(1)</script>\x00", 'x"><img src=x>.py'
    life.project = "<b>x</b>"
    life.scans[0].label = "<i>y</i>"
    page = render(life, "html").decode()
    assert not re.search(r"<(script|img|b|i)\b", page)
    for heading in ("1. Summary", "2. Open", "3. Remediations", "4. Days", "5. Came back", "6. Decisions", "7. What each scan"):
        assert f"<h2>{heading}" in page
    assert "compliant" not in page.lower()
    from io import BytesIO

    from docx import Document
    document = Document(BytesIO(render(life, "docx")))
    text = "\n".join(c.text for t in document.tables for row in t.rows for c in row.cells)
    assert "<script>alert(1)</script>" in text


def test_dates_are_checked():
    with pytest.raises(ValueError):
        DecisionInput(decision="note", reason="", person="x")
    assert _decision("note", decided_on=date(2026, 1, 1)).decided_on
