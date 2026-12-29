"""Open AI findings of earlier scans: each one is settled or stays open, and none is counted twice."""
import time

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.models import AICoverage, AnalyzeRequest, Category, Issue, Severity
from app.main import app
from app.services import database, history, scans, topic_review
from app.services.compare import compare, load_report
from app.services.history import DecisionInput, HistoryError
from app.services.lifetime import build_lifetime
from app.services.lifetime_report import render
from app.services.topic_review import Code, OldFinding, Reviewer, check_old_findings, estimate_old_check

CODE = "def find(name):\n    return query('select ' + name)\n\n\ndef drop(name):\n    remove(name)\n"
SQL = "The query is built from the name of the customer without escaping it"
SQL_TOO = "SQL injection: user input reaches the database"
OTHER = "Anyone can delete a customer, because nothing checks a permission"


class FakeAI:
    provider = "anthropic"
    model = "claude-haiku-5-5"

    def __init__(self, *found, old=None):
        self.found, self.old, self.olds = found, old, []

    def analyze_file(self, path, language, content, frameworks=None, context="", first_line=1, of_lines=None):
        return {"issues": [{"category": "security", "severity": "high", "line": 2, "recommendation": "r", **f} for f in self.found], "summary": "ok"}

    def synthesize_project(self, summaries, issues, frameworks=None, structure=""):
        return {"overall_assessment": "fine", "project_level_issues": []}

    def ask(self, system, user):
        if system != topic_review._OLD_FINDINGS:
            return {"answers": [], "issues": []}
        self.olds.append(user)
        return {"answers": self.old(user) if self.old else []}


def _sql(text=SQL, **changes):
    return {"description": text, **changes}


def _issue(**changes):
    return Issue(**{"category": Category.SECURITY, "severity": Severity.HIGH, "file": "a.py", "line": 2, "description": SQL,
                    "recommendation": "fix", "source": "llm", **changes})


def _answer(**answer):
    return lambda _: [{"id": "O1", "answer": "present", "reason": "Because.", **answer}]


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Scan a small repository with a stand-in for the AI. Returns the project."""
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path / "marks.json"))
    for name in ("api_secret_token", "allowed_local_paths"):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "scanners", "none")
    repo = tmp_path / "repo"
    repo.mkdir()

    def scan(ai, code=CODE, mode="per_file"):
        (repo / "a.py").write_text(code)
        monkeypatch.setattr("app.services.pipeline._llm_for_scan", lambda request: ai)
        scan_id = scans.start(AnalyzeRequest(source=str(repo), analysis_mode=mode))
        deadline = time.time() + 30
        while scan_id in scans._jobs:
            assert time.time() < deadline
            time.sleep(0.01)
        assert scans.get(scan_id).status == "completed", scans.get(scan_id).error
        scan.last = scan_id
        return scans.get(scan_id).project_id
    return scan


def _states(project):
    return {f.description: f.state for f in build_lifetime(project).findings}


def _forget_what_was_checked(project):
    """Make the history look as an older version left it: not confirmed, and never asked about."""
    with database.connect() as db:
        db.execute("UPDATE findings SET state = 'unconfirmed', details = json_remove(details, '$.checked_sha256') "
                   "WHERE project_id = ? AND description = ?", (project, SQL))


def test_two_known_findings_become_one(run):
    run(FakeAI(_sql()))
    project = run(FakeAI(_sql(SQL_TOO)))  # nobody answers, so both are open
    assert _states(project) == {SQL: "unconfirmed", SQL_TOO: "open"}
    first = {f.description: f.first_seen for f in build_lifetime(project).findings}
    ai = FakeAI(_sql(SQL_TOO), old=_answer(same_as="N1"))
    run(ai)
    assert SQL in ai.olds[0] and SQL_TOO in ai.olds[0]
    life = build_lifetime(project)
    assert _states(project) == {SQL: "duplicate", SQL_TOO: "open"}
    assert (life.summary.open, life.summary.found, life.summary.duplicate, life.summary.fixed) == (1, 1, 1, 0)
    kept = next(f for f in life.findings if f.state == "open")
    assert kept.first_seen == first[SQL]
    gone = next(f for f in life.findings if f.state == "duplicate")
    assert SQL_TOO in gone.note
    assert "Merged into another finding" in render(life, "html").decode()
    # It is settled, so the next scan does not pay for it again.
    ai = FakeAI(_sql(SQL_TOO))
    run(ai)
    assert not ai.olds and _states(project) == {SQL: "duplicate", SQL_TOO: "open"}
    # When the old words come back, that is still the one problem.
    run(FakeAI(_sql()))
    assert sorted(f.state for f in build_lifetime(project).findings) == ["duplicate", "open"]
    # And when it comes back after its fix, too.
    with database.connect() as db:
        db.execute("UPDATE findings SET state = 'fixed' WHERE state = 'open'")
    run(FakeAI(_sql()))
    assert sorted(f.state for f in build_lifetime(project).findings) == ["duplicate", "open"]


def test_going_through_the_history_again_gives_the_same_result(run):
    run(FakeAI(_sql()))
    run(FakeAI(_sql(SQL_TOO)))
    project = run(FakeAI(_sql(SQL_TOO), old=_answer(same_as="N1")))
    before = build_lifetime(project).model_dump(exclude={"generated_at"})
    with database.connect() as db:
        history._rebuild(db, project)
        kept, gone = (next(f for f in history.findings_in(db, project) if f.state == s) for s in ("open", "duplicate"))
    assert gone.same_as == kept.id
    assert build_lifetime(project).model_dump(exclude={"generated_at"}) == before


def test_a_person_can_say_that_it_is_a_separate_problem(run):
    run(FakeAI(_sql()))
    run(FakeAI(_sql(SQL_TOO)))
    project = run(FakeAI(_sql(SQL_TOO), old=_answer(same_as="N1")))
    gone = next(f for f in build_lifetime(project).findings if f.state == "duplicate")
    with pytest.raises(HistoryError, match="same problem"):
        history.decide(project, gone.id, DecisionInput(decision="fixed", reason="r", person="Robin"))
    history.decide(project, gone.id, DecisionInput(decision="reopened", reason="Two queries", person="Robin"))
    assert _states(project)[SQL] == "open"
    for code in (CODE, CODE + "\nx = 1\n"):  # the AI says it again, which does not count any more
        run(FakeAI(_sql(SQL_TOO), _sql(OTHER, line=6), old=_answer(same_as="N1")), code)
        assert _states(project)[SQL] in ("open", "unconfirmed")


@pytest.mark.parametrize(("old", "kept"), [
    ({}, {"severity": "medium"}),
    ({}, {"category": "bug"}),
    ({"category": "bug"}, {"category": "refactoring"}),
])
def test_a_finding_never_goes_into_a_lesser_one(run, old, kept):
    run(FakeAI(_sql(**old)))
    project = run(FakeAI(_sql(SQL_TOO, **kept)))
    run(FakeAI(_sql(SQL_TOO, **kept), old=_answer(same_as="N1")))
    with database.connect() as db:
        assert {f.issue.description: f.state for f in history.findings_in(db, project)} == {SQL: "open", SQL_TOO: "open"}


def test_it_does_not_go_into_one_that_a_person_set_aside(run):
    run(FakeAI(_sql()))
    project = run(FakeAI(_sql(SQL_TOO)))
    too = next(f for f in build_lifetime(project).findings if f.description == SQL_TOO)
    history.decide(project, too.id, DecisionInput(decision="not_applicable", reason="Internal", person="Robin"))
    run(FakeAI(_sql(SQL_TOO), old=_answer(same_as="N1")))
    assert _states(project) == {SQL: "unconfirmed", SQL_TOO: "not_applicable"}
    assert any("set aside" in f.note for f in build_lifetime(project).findings)
    ai = FakeAI(_sql(SQL_TOO))
    run(ai)
    assert not ai.olds  # the finding that was set aside is not news


def test_nothing_happens_to_a_finding_when_its_file_did_not_change(run):
    project = run(FakeAI(_sql(), _sql(OTHER, line=6)))
    run(None, mode="static")
    ai = FakeAI(_sql(OTHER, line=6))
    run(ai)
    assert not ai.olds and _states(project) == {SQL: "open", OTHER: "open"}


def test_what_an_older_version_left_behind_is_asked_about_once(run):
    project = run(FakeAI(_sql(), _sql(OTHER, line=6)))
    _forget_what_was_checked(project)
    ai = FakeAI(_sql(OTHER, line=6), old=_answer(answer="gone", reason="The name is a constant."))
    run(ai)
    [f] = [f for f in build_lifetime(project).findings if f.description == SQL]
    assert len(ai.olds) == 1
    assert (f.state, f.ai_says_gone, f.ai_takes_back) == ("unconfirmed", False, True)  # nothing was fixed
    assert "The name is a constant." in f.note and "Confirm the fix" not in f.note
    ai = FakeAI(_sql(OTHER, line=6))
    run(ai)
    assert not ai.olds and _states(project)[SQL] == "unconfirmed"


def test_the_comparison_of_two_scans_knows_duplicates(run):
    run(FakeAI(_sql(), _sql(SQL_TOO)))
    first = load_report(scans.get_report(run.last))
    run(FakeAI(_sql(SQL_TOO), old=_answer(same_as="N1")), CODE + "\nx = 1\n")
    result = compare(first, load_report(scans.get_report(run.last)))
    assert not result.unconfirmed and not result.fixed and not result.new
    assert any("same problem" in f.reason for f in result.remaining)


def test_a_person_confirms_many_at_once(run):
    project = run(FakeAI(_sql(), _sql(OTHER, line=6)))
    gone = lambda _: [{"id": f"O{n}", "answer": "gone", "reason": "Changed."} for n in (1, 2)]  # noqa: E731
    run(FakeAI(old=gone), "x = 1\n")
    found = build_lifetime(project).findings
    assert all(f.ai_says_gone for f in found)
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    body = {"decision": "fixed", "reason": "Read the change", "person": "Robin", "finding_ids": [f.id for f in found]}
    url = f"/api/projects/{project}/decisions"
    assert client.post(url, json={**body, "decision": "accepted_risk"}).status_code == 400
    assert client.post(url, json={**body, "person": " "}).status_code == 400
    assert client.post(url, json={**body, "finding_ids": [found[0].id, "other"]}).status_code == 400
    assert set(_states(project).values()) == {"unconfirmed"}
    assert client.post(url, json=body).json() == {"recorded": 2}
    assert set(_states(project).values()) == {"fixed"}
    assert client.post(url, json=body).status_code == 400  # they are not open any more


# --- cost -------------------------------------------------------------------------------------------


def _check(ai, old, new=(), texts=None, **limits):
    coverage = AICoverage()
    texts = texts or {o.issue.file: CODE for o in old}
    again = check_old_findings(Reviewer(ai, Code(texts), coverage), old, new, dict.fromkeys(texts, "now"), **limits)
    return coverage, again


def test_the_cost_is_limited_and_the_worst_go_first():
    old = [OldFinding(_issue(file=f"{n}.py", severity=Severity.CRITICAL if n == 7 else Severity.LOW), "before") for n in range(10)]
    _, requests, cost = estimate_old_check(dict.fromkeys((o.issue.file for o in old), 20), old, FakeAI.model, None, None)
    assert requests == 10
    ai = FakeAI()
    coverage, _ = _check(ai, old, max_cost=cost / 4)
    assert 1 <= len(ai.olds) <= 4 and "7.py" in ai.olds[0]
    assert "stops at about" in coverage.steps[0].problem and coverage.steps[0].wanted == 10
    assert estimate_old_check({"1.py": 20}, old, FakeAI.model, None, 0)[0] == 0


def test_a_model_without_a_price_and_an_own_limit():
    old = [OldFinding(_issue(description=f"Problem {n} {'abcdefghij'[n % 10] * 30}"), "before") for n in range(130)]
    for model, limits, asked in (("unknown", {}, 100), ("unknown", {"limit": 40}, 40), (FakeAI.model, {}, 130), (FakeAI.model, {"limit": 0}, 0)):
        ai = FakeAI()
        ai.model = model
        _check(ai, old, max_cost=2, **limits)
        assert sum(o.split("<new>")[0].count("] security, a.py") for o in ai.olds) == asked
        assert estimate_old_check({"a.py": 20}, old, model, limits.get("limit"), 2)[0] == asked


def test_only_the_places_of_a_long_file_are_sent():
    text = "".join(f"def f{n}():\n    return {n} + {'x' * 60}\n\n\n" for n in range(4000))
    old = [OldFinding(_issue(line=8002), "before")]
    ai = FakeAI(old=_answer(answer="gone"))
    coverage, _ = _check(ai, old, texts={"a.py": text})
    assert "def f2000()" in ai.olds[0] and "def f5()" not in ai.olds[0]
    assert coverage.old_findings[0].answer == "unsure"  # the rest of the file was not shown


def test_the_estimate_of_a_rescan_includes_the_check(run, monkeypatch):
    monkeypatch.setattr(settings, "anthropic_model", FakeAI.model)
    run(FakeAI(_sql(), _sql(OTHER, line=6)))
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    found = client.get(f"/api/scans/{run.last}/rescan").json()
    assert found["old_findings"] == 2 and 0 < found["old_findings_cost_usd"] < found["cost_usd"]
    monkeypatch.setattr(settings, "old_findings_max", 0)
    without = client.get(f"/api/scans/{run.last}/rescan").json()
    assert without["old_findings"] == 0 and without["cost_usd"] < found["cost_usd"]
