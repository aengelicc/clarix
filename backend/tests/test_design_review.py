"""The AI's judgement of the design, with a stand-in for the AI and invented samples."""
import re

import pytest

from app.core.config import settings
from app.core.models import AICoverage, Category, Severity
from app.services import design_review
from app.services.ai_review import SpendingLimitReached
from app.services.audit_report import build_audit_report
from app.services.fix_plan import build_plan
from app.services.sarif import all_issues
from app.services.topic_review import Code
from tests.test_architecture import AGAINST, _shop
from tests.test_performance import _write
from tests.test_topic_review import FakeAI, _scan


@pytest.fixture(autouse=True)
def _alone(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))
    monkeypatch.setattr(settings, "scanners", "none")


def _problem(*places, **changes):
    return {"severity": "medium", "title": "Two copies of one job", "description": "Both send mail.", "why": "A fix in one is missed in the other.",
            "present": "a and b -> mail server", "proposed": "a and b -> mail.py -> mail server", "recommendation": "Keep one.",
            "steps": ["Move it.", "Use it."], "effort": "small", "intended": "", "places": [dict(zip(("file", "line"), p, strict=False)) for p in places],
            **changes}


def _design(root, answer, files, **kwargs):
    """Scan with an AI that answers from {part of the question: reply}."""
    _write(root, files)
    ai = FakeAI(design=lambda system, user: next((r for part, r in answer.items() if part in system), {}))
    report = _scan(root, ai, scanners="codemap,architecture", **kwargs)
    return ai, report, [i for i in all_issues(report) if i.category == Category.ARCHITECTURE and i.source == "llm"]


MAIL = "import smtplib\n\ndef send_welcome_mail(to):\n    server = smtplib.SMTP('mail')\n    server.sendmail('a', to, 'x')\n    server.quit()\n    return True\n"


def _sent(ai, about):
    return next((user for system, user in ai.designs if about in system), "")


def test_the_right_code_is_sent_for_each_question(tmp_path):
    ai, _, _ = _design(tmp_path, {}, {
        "shop/signup.py": MAIL, "shop/orders.py": MAIL.replace("send_welcome_mail", "sendWelcomeMail"),
        "shop/carts.py": "CARTS = {}\nLABELS = {}\n\ndef add_item(user, item):\n    CARTS[user] = item\n\ndef label(x):\n    return LABELS[x]\n",
        "web/Cart.jsx": "export function Cart({ items }) {\n  const total_price = items.reduce((sum, i) => sum + i.price * 0.9, 0);\n  return total_price;\n}\n",
        "shop/prices.py": "def total_price(items):\n    return sum(i.price for i in items) * 0.8\n",
        "tests/test_mail.py": MAIL,
    })
    twice = _sent(ai, "work that seems to be done twice")
    assert "=== shop/signup.py" in twice and "=== shop/orders.py" in twice and "tests/" not in twice
    assert "smtplib.SMTP" in _sent(ai, "calls to other services")
    memory = _sent(ai, "memory of one process")
    assert "CARTS = {}" in memory and "def add_item" in memory and "def label" not in memory
    rules = _sent(ai, "business rules in the user interface")
    assert "* 0.9" in rules and "* 0.8" in rules


def test_nothing_is_asked_when_there_is_nothing_to_ask_about():
    def requests(texts):
        return [step.id for step, _ in design_review.compare_design(Code(texts), lambda: None, 10_000, {})[0]]
    assert requests({"a.py": "def add(a, b):\n    return a + b\n", "b.py": "NAMES = {}\n"}) == []
    assert requests({"web/A.jsx": "const total = a + b;\n"}) == []  # no server to differ from
    copies = {f"m{n}.py": "def load_data(self):\n" + "    x = 1\n" * 6 for n in range(9)}
    assert requests(copies) == []  # an interface, not copies
    calls = {"a.py": "def load_data(x):\n" + "    x = 1\n" * 6, "b.py": "def load_data_(x):\n" + "    x = 1\n" * 6 + "    return load_data(x)\n"}
    assert requests(calls) == []


def test_a_finding_needs_real_places_a_consequence_and_advice(tmp_path):
    files = {"shop/signup.py": MAIL, "shop/orders.py": MAIL, "shop/other.py": "x = 1"}
    good = _problem(("shop/signup.py", 3), ("shop/orders.py", 3), severity="high")
    bad = [_problem(("shop/signup.py", 3)), _problem(("shop/signup.py", 3), ("made/up.py", 3)), _problem(("shop/signup.py", 3), ("shop/orders.py", 900)),
           {**good, "why": ""}, {**good, "recommendation": None}, {**good, "places": "x"}]
    ai, report, found = _design(tmp_path, {"done twice": {"problems": [good, *bad, "x"]}}, files)
    [issue] = found
    assert (issue.file, issue.line, [p.file for p in issue.other_places]) == ("shop/signup.py", 3, ["shop/orders.py"])
    assert issue.severity == Severity.MEDIUM  # copies alone cause no outage
    assert issue.design.proposed == "a and b -> mail.py -> mail server" and issue.design.effort == "small"
    assert report.coverage.ai.findings_dropped == len(bad)
    assert report.overall_risk_score == 0 and issue not in report.security_findings
    [task] = [t for t in build_plan(report).tasks if t.title == issue.design.title]
    assert task.steps == ["Move it.", "Use it."]
    assert "Proposed structure: a and b -&gt; mail.py" in build_audit_report(report)


def test_an_outage_can_be_high(tmp_path):
    files = {"a.py": MAIL, "b.py": "", "c.py": ""}
    _, _, [issue] = _design(tmp_path, {"calls to other services": {"problems": [_problem(("a.py", 4), severity="critical")]}}, files)
    assert issue.severity == Severity.HIGH


@pytest.mark.parametrize("quote, source", [
    ("Orders must keep their own copy of the mail code", "ARCHITECTURE.md"), ("One mail for each kind of customer, on purpose", "shop/orders.py"),
    ("The team has decided that this is fine", ""), ("mail", ""),
])
def test_a_reason_counts_only_when_it_is_really_there(tmp_path, quote, source):
    files = {"shop/signup.py": MAIL, "shop/orders.py": f"# One mail for each kind\n# of customer, on purpose.\n{MAIL}", "x.py": "",
             "ARCHITECTURE.md": "Orders must keep their own\ncopy of the mail code."}
    item = _problem(("shop/signup.py", 3), ("shop/orders.py", 5), intended=quote)
    _, _, [issue] = _design(tmp_path, {"done twice": {"problems": [item]}}, files)
    assert issue.design.intended_in == source and bool(issue.design.intended) == bool(source)
    assert issue.severity == (Severity.LOW if source else Severity.MEDIUM)


def test_the_verdict_on_the_whole_design(tmp_path):
    reply = {"verdict": "A small shop with a clear split.", "fits": "Partly", "problems": [
        _problem(("shop/web/page1.py",), title="Pages do everything"), _problem(("nowhere.py",))]}
    ai, report, found = _design(tmp_path, {"not the code itself": reply}, {**_shop(), "README.md": "A shop."})
    asked = _sent(ai, "not the code itself")
    assert "- shop/web/page1.py: ok" in asked and "shop/web" in asked and "## Document README.md\n\nA shop." in asked
    assert (report.design_review.verdict, report.design_review.fits) == ("A small shop with a clear split.", "partly")
    assert [(i.file, i.line, i.design.title) for i in found] == [("shop/web/page1.py", None, "Pages do everything")]


def test_opinions_on_the_findings_of_the_checks(tmp_path):
    def answer(verdict, **more):
        return {"exactly this code": {"answers": [{"id": "F1", "verdict": verdict, "reason": "Because.", "file": "shop/core/mail.py", "line": 2, **more}]}}

    def checked(name, reply):
        _, report, _ = _design(tmp_path / name, reply, _shop(**AGAINST))
        return next(i for i in all_issues(report) if i.source == "architecture")
    plain = checked("a", answer("disputed", steps=["Do not."]))
    assert plain.second_look.verdict == "disputed" and "Do not." not in plain.design.steps
    better = checked("b", answer("confirmed", steps=["Move STYLE into shop/core/style.py."]))
    assert better.second_look.proof.line == 2 and better.design.steps == ["Move STYLE into shop/core/style.py."]
    assert checked("c", answer("confirmed", line=99)).second_look.verdict == "unsure"


def test_the_summary_knows_the_verdict_and_does_not_repeat_it(tmp_path):
    seen = []

    class AI(FakeAI):
        def synthesize_project(self, summaries, issues, frameworks=None, structure=""):
            seen.append(structure)
            return {"overall_assessment": "fine"}
    _write(tmp_path, _shop(**AGAINST))
    _scan(tmp_path, AI(design=lambda system, user: {"verdict": "Sound."} if "not the code itself" in system else {}), "codemap,architecture")
    assert "The verdict: Sound." in seen[0] and "shop/core depends on shop/web" in seen[0]


def test_the_spending_limit_and_what_was_left_out(tmp_path):
    def stop(system, user):
        raise SpendingLimitReached
    _write(tmp_path, _shop(**AGAINST))
    report = _scan(tmp_path, FakeAI(design=stop), "codemap,architecture")
    assert report.design_review.verdict == "" and any(i.source == "architecture" for i in all_issues(report))
    assert re.search(r"design as a whole \(0 of \d+ pieces, the spending limit was reached\)", " ".join(report.coverage.notes))


def test_it_works_without_the_checks_and_can_be_turned_off(tmp_path):
    _write(tmp_path, _shop())
    reply = {"verdict": "Fine.", "fits": "yes"}
    report = _scan(tmp_path, FakeAI(design=lambda system, user: reply), "none")
    assert report.design_review.verdict == "Fine."
    off = FakeAI(design=lambda system, user: reply)
    assert _scan(tmp_path, off, "none", cross_file_review=False).design_review is None and off.designs == []
    assert AICoverage().steps == []
