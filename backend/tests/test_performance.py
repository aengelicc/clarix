"""Speed and structure checks, load tests, and the stores behind rules and marks."""
import json
import sys

import pytest

from app.core.config import settings
from app.core.models import Category, Issue, SecurityRuleCreate, SecurityRuleUpdate, Severity
from app.services import codemap, database, fp_store, rules_store
from app.services.analyzer import CodeAnalyzer, risk_score
from app.services.audit_report import build_audit_report
from app.services.compare import compare, findings
from app.services.context import extract_imports, resolve_import
from app.services.external_scanners import SCANNERS, _parse_oxlint
from app.services.file_utils import discover_files
from app.services.load_test import LoadTestError, LoadTestRequest, check_hosts, run
from clarix_cli.cli import main
from tests.test_coverage import StubLLM
from tests.test_scans import _until, client  # noqa: F401

posix = pytest.mark.skipif(sys.platform == "win32", reason="the stand-in for Vegeta is a shell script")


@pytest.fixture(autouse=True)
def _no_scanners(monkeypatch):
    monkeypatch.delenv("CLARIX_FP_MARKS_FILE", raising=False)
    monkeypatch.setattr(settings, "scanners", "none")


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _loops(tmp_path, code, name="a.py"):
    _write(tmp_path, {name: code})
    return [(f["rule"], f["line"]) for f in codemap.build(tmp_path)["findings"]]


# --- queries and requests in loops ------------------------------------------------


@pytest.mark.parametrize("code, rule", [
    ("for i in ids:\n    User.objects.get(pk=i)", "query-in-loop"),
    ("for u in users:\n    u.posts = Post.objects.filter(user=u).count()", "query-in-loop"),
    ("for u in users:\n    cursor.execute('SELECT 1 WHERE id = %s', [u.id])", "query-in-loop"),
    ("for u in users:\n    self.db.session.query(Post).filter_by(user=u).all()", "query-in-loop"),
    ("for u in users:\n    session.get(Post, u.id)", "query-in-loop"),
    ("for u in users:\n    key = u.id\n    Post.objects.get(id=key)", "query-in-loop"),
    ("x = [\n Post.objects.get(id=i) for i in ids]", "query-in-loop"),
    ("for u in urls:\n    requests.get(u, timeout=3)", "request-in-loop"),
    ("async def f():\n  async for u in urls:\n    session.post(u)", "request-in-loop"),
])
def test_calls_made_for_every_item_are_found(tmp_path, code, rule):
    assert [r for r, _ in _loops(tmp_path, code)] == [rule]


@pytest.mark.parametrize("code", [
    "User.objects.filter(id__in=ids)",
    "for user in User.objects.filter(active=True):\n    print(user)",
    "for attempt in range(3):\n    requests.get(url, timeout=3)",
    "while more:\n    page = requests.get(url, timeout=3)",
    "for statement in statements:\n    cursor.execute(statement)",
    "for batch in batched(rows, 100):\n    cursor.execute(sql, batch)",
    "for start in range(0, n, 500):\n    cursor.execute(sql, [start])",
    "for name in ('a', 'b'):\n    requests.get(name, timeout=3)",
    "for u in users:\n    def later():\n        return Post.objects.get(id=1)",
    "for rows in groups:\n    Post.objects.bulk_create(rows)",
    "for key in keys:\n    settings.get(key)",
])
def test_code_without_a_better_form_is_not_reported(tmp_path, code):
    assert _loops(tmp_path, code) == []


def test_test_code_may_be_slow(tmp_path):
    assert _loops(tmp_path, "for i in ids:\n    User.objects.get(pk=i)", "tests/test_a.py") == []


# --- the map ------------------------------------------------------------------------


def test_imports_are_followed_between_files(tmp_path):
    _write(tmp_path, {
        "src/shop/__init__.py": "", "src/shop/api.py": "import json\nfrom . import db\nfrom shop.models.user import User",
        "src/shop/db.py": "from shop.models import user", "src/shop/models/__init__.py": "",
        "src/shop/models/user.py": "from ..util import x", "src/shop/util.py": "x = 1",
        "web/app.ts": "import a from './lib/a'\nexport { b } from './lib'\nimport React from 'react'\nconst c = require('./c.js')",
        "web/lib/a.tsx": "import {z} from '@/z'", "web/lib/index.js": "", "web/c.ts": "", "web/src/z.ts": "",
        "web/src/json.py": "",
    })
    result = codemap.build(tmp_path)
    assert result["findings"] == []
    used = {f["file"]: f["used_by"] for f in result["map"]["most_used"]}
    assert used == {
        "src/shop/db.py": 1, "src/shop/models/user.py": 2, "src/shop/util.py": 1,
        "web/lib/a.tsx": 1, "web/lib/index.js": 1, "web/c.ts": 1, "web/src/z.ts": 1,
    }
    folders = {f["name"]: f["uses"] for f in result["map"]["folders"]}
    assert folders["src/shop"] == {"src/shop/models": 2}


def test_import_circles_are_found_unless_they_are_harmless(tmp_path):
    _write(tmp_path, {
        "a.py": "import b", "b.py": "import c", "c.py": "import a",
        "d.py": "import e", "e.py": "def f():\n    import d",
        "g.py": "import h", "h.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import g",
        "i.ts": "import {j} from './j'", "j.ts": "import type {I} from './i'",
    })
    [found] = codemap.build(tmp_path)["findings"]
    assert found["files"] == found["circle"] == ["a.py", "b.py", "c.py"]


def test_long_chains_and_broken_files_do_not_stop_the_map(tmp_path):
    _write(tmp_path, {f"m{n}.py": f"import m{n + 1}" for n in range(1500)})
    _write(tmp_path, {"broken.py": "def (", "deep.py": "x = " + "(\n" * 5000 + ")" * 5000, "nul.py": "\0"})
    result = codemap.build(tmp_path)
    assert set(result["unread"]) >= {"broken.py", "deep.py"}
    assert result["map"]["links"] == 1499


def _scan(root, *names, llm=None, mode="static", project=None, frameworks=None):
    found = discover_files(str(root), max_file_size_kb=5120)
    chosen = [s for s in SCANNERS if s.id in names]
    return CodeAnalyzer(
        llm, scanners=chosen, scanner_options={"max_file_size_kb": 1000, "timeout": 60}, project=project, frameworks=frameworks,
    ).analyze_repo(str(root), found.files, "repo", "local", mode=mode, discovery=found)


SLOW = ("import time\nasync def f():\n    time.sleep(1)  # noqa\n\n"
        "def g(ids):\n    for i in ids:\n        User.objects.get(pk=i)\n")


def test_speed_findings_are_reported_but_are_not_security_findings(tmp_path):
    _write(tmp_path, {"a.py": SLOW, "ruff.toml": "exclude = ['*.py']"})
    before = _scan(tmp_path, "ruff", "codemap")
    assert {s.id: s.status for s in before.coverage.scanners} == {"ruff": "completed", "codemap": "completed"}
    assert {(i.weakness, i.line) for i in findings(before)} == {("blocking-async", 3), ("query-in-loop", 7)}
    assert before.overall_risk_score == 0 and before.security_findings == []
    assert before.code_map.files == 1
    page = build_audit_report(before)
    assert "<strong>0 open findings</strong>" in page
    assert "queries the database again" in page.split("Speed and structure")[1]

    _write(tmp_path, {"a.py": SLOW.replace("time.sleep(1)", "pass")})
    result = compare(before, _scan(tmp_path, "ruff", "codemap"))
    assert [f.issue.weakness for f in result.fixed] == ["blocking-async"]
    assert [f.issue.weakness for f in result.remaining] == ["query-in-loop"]


def test_oxlint_report(tmp_path):
    def found(code, file):
        return {"code": code, "message": "m", "filename": str(tmp_path / file), "labels": [{"span": {"line": 4}}]}
    result = _parse_oxlint({"diagnostics": [
        found("eslint(no-await-in-loop)", "a.ts"), found("eslint(no-await-in-loop)", "a.test.ts"),
        {"message": "Unexpected token", "filename": str(tmp_path / "bad.js"), "labels": []},
    ]}, tmp_path)
    assert [(i.rule_id, i.file, i.line, i.category) for i in result.issues] == [
        ("oxlint:no-await-in-loop", "a.ts", 4, Category.PERFORMANCE)]
    assert result.unread == ["bad.js"]


def test_the_ai_architecture_review_sees_the_whole_structure(tmp_path):
    seen = {}

    class Reviewer(StubLLM):
        def synthesize_project(self, file_summaries, all_issues, frameworks=None, structure=""):
            seen["structure"] = structure
            return {"overall_assessment": "ok"}
    _write(tmp_path, {"a.py": "import b", "b.py": "import a"})
    _scan(tmp_path, "codemap", llm=Reviewer(), mode="per_file")
    assert "2 imports between them" in seen["structure"] and "a.py imports b.py" in seen["structure"]


# --- risk score ------------------------------------------------------------------------


def test_risk_score_goes_down_when_the_worst_findings_are_fixed():
    def score(category=Category.SECURITY, **counts):
        return risk_score([Issue(category=category, severity=s, file="a", description="d", recommendation="r")
                           for s, n in counts.items() for _ in range(n)])
    assert score() == score(Category.PERFORMANCE, high=3) == 0
    many, one, none = score(critical=300, high=9), score(critical=1, high=9), score(high=9)
    assert 100 > many > one == 75 > none >= 50 > score(medium=5000) >= 25 > score(low=5000) > 0


# --- rules and marks ----------------------------------------------------------------------


def test_rule_changes_are_kept_apart_from_the_built_in_rules(tmp_path):
    shipped = rules_store._BUILTIN_FILE.read_bytes()
    first = rules_store.get_all_rules()[0]
    rules_store.update_rule(first.id, SecurityRuleUpdate(enabled=False))
    custom = rules_store.add_rule(SecurityRuleCreate(
        name="n", pattern="abc", severity="low", description="d", recommendation="r"))
    assert rules_store._BUILTIN_FILE.read_bytes() == shipped
    saved = json.loads((database.data_dir() / "rules.json").read_text())
    assert saved["changed"] == {first.id: {"enabled": False}}
    assert not rules_store.get_all_rules()[0].enabled
    assert rules_store.get_all_rules()[-1] == custom

    rules_store.bulk_update_enabled(True)
    rules_store.delete_rule(custom.id)
    assert rules_store.get_all_rules()[0] == first
    with pytest.raises(ValueError, match="cannot be deleted"):
        rules_store.delete_rule(first.id)
    with pytest.raises(KeyError):
        rules_store.update_rule("nope", SecurityRuleUpdate(enabled=False))


def test_damaged_settings_stop_a_scan_instead_of_changing_it(tmp_path, client, capsys):  # noqa: F811
    _write(tmp_path, {"a.py": "x = 1"})
    (database.data_dir() / "rules.json").write_text('{"changed": ')
    response = client.post("/api/analyze", json={"source": str(tmp_path), "analysis_mode": "static"})
    assert response.status_code == 400 and "Repair or delete it" in response.json()["detail"]
    assert "Repair or delete it" in client.get("/api/rules").json()["detail"]
    assert main(["rules"]) == 2


def test_marks_stay_in_their_project(tmp_path):
    _write(tmp_path, {"a.py": "x = eval(data)\n"})
    [issue] = findings(_scan(tmp_path))
    fp_store.add_mark("a.py", reason="ok", rule_id=issue.rule_id, project="https://github.com/a/one")
    assert findings(_scan(tmp_path, project="https://github.com/a/one")) == []
    assert len(findings(_scan(tmp_path, project="https://github.com/a/two"))) == 1
    fp_store.add_mark("a.py", rule_id=issue.rule_id)  # as older versions wrote them
    assert findings(_scan(tmp_path, project="https://github.com/a/two")) == []


def _start(client, root):  # noqa: F811
    scan = client.post("/api/scans", json={"source": str(root), "analysis_mode": "static"}).json()["id"]
    _until(lambda: client.get(f"/api/scans/{scan}").json()["status"] == "completed")
    return scan


def test_marking_a_finding_from_its_report(client, tmp_path):  # noqa: F811
    _write(tmp_path, {"a.py": "x = eval(data)\n"})
    scan = _start(client, tmp_path)
    [issue] = client.get(f"/api/scans/{scan}/report").json()["file_analyses"][0]["issues"]
    body = {k: issue[k] for k in ("file", "rule_id", "description")}
    url = f"/api/scans/{scan}/false-positives"
    assert client.post(url, json=body).status_code == 422  # an auditor needs the reason
    assert client.post(url, json={**body, "file": "b.py", "reason": "x"}).status_code == 404
    mark = client.post(url, json={**body, "reason": "Only constants"}).json()
    assert client.get(url).json() == [mark] and mark["description"] == issue["description"]
    later = client.get(f"/api/scans/{_start(client, tmp_path)}/report").json()
    assert later["file_analyses"][0]["issues"] == []
    assert later["coverage"]["suppressed"][0]["reason"] == "Only constants"
    client.delete(f"/api/fp-marks/{mark['id']}")
    assert client.get(url).json() == []


# --- load tests --------------------------------------------------------------------------------


@pytest.mark.parametrize("url", ["https://example.com/", "http://localhost.example.com/", "http://127.0.0.1.nip.io/"])
def test_load_tests_only_go_to_allowed_hosts(url):
    with pytest.raises(LoadTestError, match="not allowed"):
        check_hosts([url], ["localhost", "127.0.0.1", ""])


@pytest.mark.parametrize("change", [
    {"urls": ["file:///etc/passwd"]}, {"urls": ["http://user:pw@localhost/"]}, {"urls": []}, {"users": [0]},
    {"users": [100_000]}, {"seconds": 3600},
])
def test_unreasonable_load_tests_are_refused(change):
    with pytest.raises(ValueError):
        LoadTestRequest(**{"urls": ["http://localhost/"], **change})


@pytest.fixture
def vegeta(tmp_path_factory, monkeypatch):
    """A stand-in for Vegeta. Each step is given as (milliseconds, status, error) for its replies."""
    folder = tmp_path_factory.mktemp("bin")
    monkeypatch.setenv("PATH", str(folder))

    def install(steps):
        (folder / "steps.json").write_text(json.dumps(steps))
        (folder / "vegeta").write_text(f"""#!{sys.executable}
import csv, json, os, sys
folder = {str(folder)!r}
options = dict(a[1:].split("=", 1) for a in sys.argv[2:] if a.startswith("-"))
with open(folder + "/calls", "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "attack":
    with open(folder + "/targets", "w") as f: f.write(open(options["targets"]).read())
else:
    steps = json.load(open(folder + "/steps.json"))
    json.dump(steps[1:], open(folder + "/steps.json", "w"))
    out = csv.writer(open(options["output"], "w"))
    for n, (ms, status, error) in enumerate(steps[0]):
        out.writerow([10**18 + n * 10**7, status, int(ms * 1e6), 0, 0, error, "", "", n, "GET", "http://localhost/a", ""])
""")
        (folder / "vegeta").chmod(0o755)
        return folder
    return install


OK = [(100, 200, "")] * 99


@posix
def test_load_test_finds_how_many_users_are_within_the_limits(vegeta):
    folder = vegeta([[*OK, (900, 200, "")], [(600, 200, "")] * 10, [(100, 200, "")] * 10])
    request = LoadTestRequest(urls=["http://localhost/a"], users=[50, 1, 10], headers={"Cookie": "cookie-value"})
    result = run(request, ["localhost"])
    assert [(s.users, s.p50_ms, s.p95_ms, s.within_limits) for s in result.steps] == [
        (1, 100, 100, True), (10, 600, 600, False), (50, 100, 100, True)]
    assert result.users_within_limits == 1 and not result.passed
    assert json.loads((folder / "targets").read_text())["header"] == {"Cookie": ["cookie-value"]}
    calls = (folder / "calls").read_text()
    assert "cookie-value" not in calls and "-redirects=-1" in calls


@posix
def test_load_test_stops_when_the_application_fails(vegeta):
    vegeta([[(5, 0, "dial tcp: connection refused")] * 10])
    result = run(LoadTestRequest(urls=["http://localhost/a"]), ["localhost"])
    assert len(result.steps) == 1 and result.users_within_limits == 0
    assert "Failed requests: Connection refused (10)." in result.notes
    assert any("left out" in n for n in result.notes)


def test_load_test_without_vegeta_says_how_to_install_it(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(LoadTestError, match="brew install vegeta"):
        run(LoadTestRequest(urls=["http://localhost/a"]), ["localhost"])


@posix
def test_load_test_through_the_api(client, tmp_path, vegeta, monkeypatch):  # noqa: F811
    _write(tmp_path, {"a.py": "x = 1"})
    scan = _start(client, tmp_path)
    vegeta([[*OK, (100, 302, "")]])
    url = f"/api/scans/{scan}/load-tests"
    body = {"urls": ["http://localhost/a"], "users": [3], "headers": {"Cookie": "top-secret"}}
    assert client.post(url, json={**body, "urls": ["http://10.0.0.1/"]}).status_code == 400
    assert client.post(url, json=body).status_code == 202
    _until(lambda: client.get(url).json()[0]["status"] != "running")
    [test] = client.get(url).json()
    assert test["result"]["passed"] and test["result"]["users_within_limits"] == 3
    assert "redirects" in test["result"]["notes"][0]
    assert b"top-secret" not in b"".join(p.read_bytes() for p in database.data_dir().glob("clarix.db*"))
    assert "up to 3 users" in client.get(f"/api/scans/{scan}/audit-report").text

    # Once hosts are listed, only those count, and callers elsewhere never reach this machine by default.
    monkeypatch.setattr(settings, "load_test_hosts", "app.example")
    assert client.post(url, json=body).status_code == 400
    client.delete(f"/api/scans/{scan}")
    with database.connect() as db:
        assert db.execute("SELECT count(*) FROM load_tests").fetchone()[0] == 0


@posix
def test_load_command(vegeta, tmp_path, capsys):
    vegeta([[*OK], [(800, 200, "")]])
    out = tmp_path / "load.json"
    assert main(["load", "http://localhost/a", "--users", "1", "--format", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["passed"]
    assert main(["load", "http://localhost/a", "--users", "1"]) == 1
    assert "over the limit" in capsys.readouterr().out
    assert main(["load", "http://example.com/"]) == 3
    assert main(["load", "http://localhost/", "--users", "none"]) == 2


def test_severity_bands_match_the_enum():
    from app.services.analyzer import _RISK_BANDS
    assert set(_RISK_BANDS) == set(Severity) - {Severity.INFO}


def test_react_files_get_the_code_they_import_as_context(tmp_path):
    (tmp_path / "util.ts").write_text("export const a = 1\n")
    app = tmp_path / "App.tsx"
    app.write_text('import { a } from "./util"\n')
    specs = extract_imports("React TSX", app.read_text())
    assert [resolve_import(tmp_path, app, s, "React TSX") for s in specs] == [tmp_path / "util.ts"]


def test_built_in_rules_cannot_be_deleted(client):  # noqa: F811
    reply = client.delete("/api/rules/sec-secret-000")
    assert reply.status_code == 409 and "cannot be deleted" in reply.json()["detail"]
