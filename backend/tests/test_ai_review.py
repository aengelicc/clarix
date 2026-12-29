"""Which files an AI review reads, what happens when a reply is unusable, and what it costs."""
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.core.areas import area, left_out_of_ai
from app.core.config import settings
from app.core.models import AnalyzeRequest
from app.main import app
from app.services import ai_review, llm_cache, rules_store, scans
from app.services.audit_report import build_audit_report
from app.services.coverage import _unread
from app.services.fix_plan import build_plan
from app.services.llm import AIReplyError, LLMClient, ReplyCutOff
from app.services.pipeline import ScanError, build_llm
from app.services.sarif import all_issues
from tests.test_coverage import KEY, StubLLM, _scan, _write

FINDING = {"category": "bug", "severity": "high", "line": "2-3", "description": "d", "recommendation": "r"}


class PartsLLM(StubLLM):
    """Records the lines it was sent. `answer` gets the first line and the text of a part."""

    def __init__(self, answer):
        super().__init__()
        self.answer, self.parts = answer, []

    def analyze_file(self, path, language, content, frameworks=None, context="", first_line=1, of_lines=None):
        self.parts.append((first_line, first_line + len(content.splitlines()) - 1))
        return self.answer(first_line, content)


def _ok(*issues):
    return {"issues": list(issues), "summary": "s"}


# --- what is sent --------------------------------------------------------------


@pytest.mark.parametrize(("path", "where", "left_out"), [
    ("app/main.py", "app", None), ("app/tests/test_main.py", "tests", "tests"), ("web/a.test.js", "tests", "tests"),
    ("README.md", "docs", "docs"), ("docs/conf.py", "docs", "docs"), ("app\\notes.md", "docs", "docs"),
    ("app/docs_view.py", "app", None), ("package.json", "app", "data"), ("project-wide", "app", None),
])
def test_areas(path, where, left_out):
    assert (area(path), left_out_of_ai(path)) == (where, left_out)


def test_application_code_goes_to_the_ai_and_the_rest_is_counted(tmp_path):
    _write(tmp_path, 2)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(KEY)
    (tmp_path / "README.md").write_text(KEY)
    (tmp_path / "data.json").write_text("{}")
    llm = StubLLM()
    c = _scan(tmp_path, llm, "per_file").coverage
    assert llm.sent == ["m000.py", "m001.py"]
    assert c.ai.left_out == {"tests": 1, "docs": 1, "data": 1}
    assert c.ai.files_wanted == 2 and not c.ai.files_not_reviewed
    assert c.complete, c.notes
    everything = StubLLM()
    _scan(tmp_path, everything, "per_file", ai_scope="all")
    assert len(everything.sent) == 5


def test_a_long_file_is_sent_in_parts_that_cover_every_line():
    text = "".join(f"def f{n}():\n    return {n}\n\n" for n in range(1000))
    parts = ai_review.split(text, 1000)
    assert "".join(p for _, p in parts) == text
    assert all(len(p) <= 4000 for _, p in parts) and all(p.startswith("def ") for _, p in parts)
    lines = text.splitlines()
    assert all(lines[first - 1] == p.splitlines()[0] for first, p in parts)
    assert ai_review.split("x" * 9000, 1000) == [(1, "x" * 4000)]  # one endless line


def test_numbered_lines_and_the_place_of_a_part_are_in_the_prompt():
    client = LLMClient.__new__(LLMClient)
    seen = []
    client._call_llm = lambda system, user: seen.append(user) or json.dumps(_ok())
    client.analyze_file("a.py", "python", "x = 1\ny = 2\n", first_line=41, of_lines=90)
    assert "41|x = 1\n42|y = 2" in seen[0] and "lines 41 to 42 of 90" in seen[0]


# --- replies that cannot be used -------------------------------------------------


def _cut_off_above(lines):
    def answer(first_line, content):
        if len(content.splitlines()) > lines:
            raise ReplyCutOff
        return _ok({**FINDING, "line": first_line})
    return answer


def test_a_cut_off_reply_is_asked_again_in_halves(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n" * 100)
    llm = PartsLLM(_cut_off_above(50))
    report = _scan(tmp_path, llm, "per_file")
    assert llm.parts == [(1, 100), (1, 50), (51, 100)]
    assert [i.line for i in all_issues(report) if i.source == "llm"] == [1, 51]
    assert report.coverage.ai.files_reviewed == 1 and not report.coverage.ai.files_failed


def test_what_was_found_before_a_part_failed_is_kept(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n" * 100)

    def answer(first_line, content):
        if len(content.splitlines()) > 50:
            raise ReplyCutOff
        if first_line > 50:
            raise AIReplyError("The AI declined to review this")
        return _ok(FINDING)
    report = _scan(tmp_path, PartsLLM(answer), "per_file")
    assert [i.line for i in all_issues(report) if i.source == "llm"] == [2]
    assert [f.reason for f in report.coverage.ai.files_failed] == ["The AI declined to review this (lines 51 to 100)"]


def test_halving_ends(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n" * 100)
    llm = PartsLLM(_cut_off_above(0))
    report = _scan(tmp_path, llm, "per_file")
    assert len(llm.parts) == 1 + 2 + 4 + 8
    assert "longer than AI_REPLY_TOKENS" in report.coverage.ai.files_failed[0].reason


def test_an_unreadable_reply_is_asked_for_once_more(tmp_path):
    _write(tmp_path, 1)
    replies = [{"_failed": True}, _ok(FINDING)]
    report = _scan(tmp_path, PartsLLM(lambda *_: replies.pop(0)), "per_file")
    assert report.coverage.ai.files_reviewed == 1


def test_unusable_replies_do_not_stop_the_review_of_other_files(tmp_path):
    _write(tmp_path, 10)

    def reply(path):
        if path < "m008.py":
            raise AIReplyError("no")
        return _ok()
    ai = _scan(tmp_path, StubLLM(reply), "per_file").coverage.ai
    assert (len(ai.files_failed), ai.files_reviewed) == (8, 2)


def _client(stop_reason="end_turn", text=None, max_cost_usd=None, model="claude-sonnet-5-6"):
    client = LLMClient(provider="anthropic", api_key="test", model=model, max_cost_usd=max_cost_usd)
    message = SimpleNamespace(
        content=[SimpleNamespace(text=text or json.dumps(_ok()))], stop_reason=stop_reason,
        usage=SimpleNamespace(input_tokens=100_000, output_tokens=10_000),
    )
    client.client = SimpleNamespace(messages=SimpleNamespace(create=lambda **_: message))
    return client


@pytest.fixture(autouse=True)
def _no_saved_replies():
    llm_cache.clear()
    yield
    llm_cache.clear()


def test_a_stop_reason_becomes_an_error_that_names_it():
    with pytest.raises(ReplyCutOff):
        _client("max_tokens")._call_llm("s", "u")
    with pytest.raises(AIReplyError, match="declined"):
        _client("refusal")._call_llm("s", "u")


# --- cost ------------------------------------------------------------------------


def test_the_scan_stops_at_the_spending_limit_and_says_so(tmp_path):
    _write(tmp_path, 5, "import os\n")
    # Each reply costs 100,000 * $2 / 1M + 10,000 * $10 / 1M = $0.30.
    ai = _scan(tmp_path, _client(max_cost_usd=0.5), "per_file").coverage.ai
    assert (ai.requests, ai.files_reviewed, round(ai.cost_usd, 2)) == (2, 2, 0.6)
    assert "spending limit" in ai.files_not_reviewed[0].reason
    assert "spending limit" in ai.architecture_error


def test_saved_replies_are_free(tmp_path):
    _write(tmp_path, 3)
    _scan(tmp_path, _client(), "per_file")
    ai = _scan(tmp_path, _client(max_cost_usd=0.01), "per_file").coverage.ai
    assert (ai.requests, ai.files_reviewed, ai.cost_usd) == (0, 3, 0)


def test_a_spending_limit_needs_a_known_price():
    with pytest.raises(ScanError, match="price"):
        build_llm("openai", "key", "some-model", max_cost_usd=1)
    assert ai_review.price("claude-haiku-4-5-20251001") == (1, 5)
    assert ai_review.price("gpt-4o-mini") is None


def test_the_estimate_covers_only_what_is_left(tmp_path):
    _write(tmp_path, 6)
    (tmp_path / "test_a.py").write_text("x = 1\n")
    report = _scan(tmp_path, _client(), "per_file", max_ai_files=2)
    found = ai_review.estimate(report, "anthropic", "claude-sonnet-5-6")
    assert (found.files, found.files_reviewed, found.left_out) == (6, 2, {"tests": 1})
    by_model = {o.model: o for o in found.options if not o.deep_model}
    assert by_model["claude-sonnet-5-6"].current and by_model["claude-sonnet-5-6"].files == 4
    assert by_model["claude-haiku-5-5"].files == 6  # another model has no saved replies
    assert 0 < by_model["claude-haiku-5-5"].cost_usd < by_model["claude-opus-5-6"].cost_usd


def test_continuing_the_ai_review_reads_the_rest(tmp_path, monkeypatch):
    _write(tmp_path, 4)
    llm = StubLLM()
    made = []
    monkeypatch.setattr("app.services.pipeline.build_llm", lambda *args: made.append(args) or llm)
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    first = client.post("/api/scans", json={"source": str(tmp_path), "source_type": "local", "max_files": 1}).json()["id"]
    _wait(first)
    assert client.get(f"/api/scans/{first}/ai-review").json()["files_reviewed"] == 1
    body = {"llm_provider": "anthropic", "llm_model": "claude-haiku-5-5", "api_key": "secret", "max_cost_usd": 3}
    assert client.post(f"/api/scans/{first}/ai-review", json=body).status_code == 202
    _wait(first)
    assert made[-1] == ("anthropic", "secret", "claude-haiku-5-5", 3, None)
    assert client.get(f"/api/scans/{first}/ai-review").json()["files_reviewed"] == 4
    saved = scans.get_request(first)
    assert (saved.llm_model, saved.api_key) == ("claude-haiku-5-5", None)
    models = client.get("/api/ai-models?provider=anthropic").json()
    assert "claude-haiku-5-5" in [m["model"] for m in models]


# --- two models -------------------------------------------------------------------

HAIKU, SONNET = "claude-haiku-5-5", "claude-sonnet-5-6"


@pytest.fixture
def sent(monkeypatch):
    """What each request to the AI asked for, with a stand-in for the service."""
    requests = []

    def create(**request):
        requests.append(request)
        about_a_file = "File: " in request["messages"][0]["content"][:10]
        reply = _ok({**FINDING, "category": "security", "line": 1}) if about_a_file else {}
        return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(reply))], stop_reason="end_turn",
                               usage=SimpleNamespace(input_tokens=100_000, output_tokens=10_000))
    fake = SimpleNamespace(messages=SimpleNamespace(create=create))
    monkeypatch.setattr("app.services.llm.LLMClient._init_client", lambda self: setattr(self, "client", fake))
    return requests


def test_a_stronger_model_does_what_needs_more_than_one_file(tmp_path, sent):
    _write(tmp_path, 3)
    report = _scan(tmp_path, build_llm("anthropic", "k", HAIKU, 10, SONNET), "per_file", cross_file_review=True)
    of = {m: [r for r in sent if r["model"] == m] for m in (HAIKU, SONNET)}
    assert len(of[HAIKU]) == 3 and all(r["messages"][0]["content"].startswith("File: ") for r in of[HAIKU])
    asked = " ".join(r["system"] for r in of[SONNET])
    assert "Decide for each finding" in asked and "architecture and deployment readiness" in asked  # second look, architecture
    assert not any(r["messages"][0]["content"].startswith("File: ") for r in of[SONNET])
    ai = report.coverage.ai
    n = len(of[SONNET])
    assert [(m.model, m.requests) for m in ai.models] == [(HAIKU, 3), (SONNET, n)]
    assert ai.requests == 3 + n and ai.cost_usd == pytest.approx(3 * 0.015 + n * 0.3)
    assert (report.metadata["llm_model"], report.metadata["llm_deep_model"]) == (HAIKU, SONNET)
    assert f"with {HAIKU} for single files and {SONNET} for the deeper checks" in build_audit_report(report)
    # The estimate reuses the replies only for the same two models.
    options = ai_review.estimate(report, "anthropic", SONNET).options
    assert [(o.model, o.deep_model) for o in options if o.current] == [(HAIKU, SONNET)]
    assert next(o for o in options if (o.model, o.deep_model) == (HAIKU, None)).files == 0


def test_both_models_share_the_spending_limit(tmp_path, sent):
    _write(tmp_path, 2)
    # Two files cost $0.03 with Haiku, and one request to Sonnet costs $0.30.
    ai = _scan(tmp_path, build_llm("anthropic", "k", HAIKU, 0.2, SONNET), "per_file", cross_file_review=True).coverage.ai
    assert [m.requests for m in ai.models] == [2, 1]
    assert "spending limit" in ai.architecture_error
    with pytest.raises(ScanError, match="price of some-model"):
        build_llm("anthropic", "k", HAIKU, 1, "some-model")


def test_one_model_does_everything_unless_there_is_a_second(monkeypatch, sent):
    assert build_llm("anthropic", "k").deep is None
    monkeypatch.setattr(settings, "anthropic_model", HAIKU)
    monkeypatch.setattr(settings, "anthropic_deep_model", SONNET)
    assert build_llm("anthropic", "k").deep.model == SONNET
    assert build_llm("anthropic", "k", HAIKU).deep is None  # named in the request, so for everything
    assert build_llm("anthropic", "k", SONNET, None, SONNET).deep is None
    assert [(m.model, m.deep_model) for m in ai_review.models("anthropic", HAIKU, SONNET)][:2] == [(HAIKU, SONNET), (HAIKU, None)]


def test_effort_is_for_single_files_only(tmp_path, monkeypatch, sent):
    _write(tmp_path, 1)
    monkeypatch.setattr(settings, "anthropic_file_effort", "high")
    report = _scan(tmp_path, build_llm("anthropic", "k", HAIKU), "per_file", cross_file_review=True)
    assert [r.get("output_config") for r in sent][:2] == [{"effort": "high"}, None]
    assert [m.model for m in report.coverage.ai.models] == [HAIKU]
    assert f"with {HAIKU} (high effort)" in build_audit_report(report)
    monkeypatch.setattr(settings, "anthropic_file_effort", "")
    before = len(sent)
    _scan(tmp_path, build_llm("anthropic", "k", HAIKU), "per_file", cross_file_review=True)
    assert len(sent) == before + 1  # only the reply about the file cannot be used again


def _wait(scan_id):
    import time
    for _ in range(200):
        if scans.get(scan_id).status not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert scans.get(scan_id).status == "completed"


def test_a_spending_limit_must_be_positive():
    with pytest.raises(ValueError):
        AnalyzeRequest(source="x", source_type="local", max_cost_usd=0)


# --- scanning again ------------------------------------------------------------


def _again(monkeypatch, tmp_path, **settings_of_scan):
    """A finished scan with AI, and a function that scans again. `made` has what each scan told the AI client."""
    made = []
    monkeypatch.setattr("app.services.pipeline.build_llm", lambda *args: made.append(args) or StubLLM())
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    body = {"source": str(tmp_path), "source_type": "local", "llm_provider": "anthropic", "llm_model": "claude-sonnet-5-6"}
    first = client.post("/api/scans", json={**body, **settings_of_scan}).json()["id"]
    _wait(first)
    made.clear()
    return client, first, made, lambda **options: client.post(f"/api/scans/{first}/rescan", json=options)


def test_a_rescan_with_ai_needs_a_yes(tmp_path, monkeypatch):
    _write(tmp_path, 2)
    client, first, made, again = _again(monkeypatch, tmp_path)
    found = client.get(f"/api/scans/{first}/rescan").json()
    assert (found["uses_ai"], found["model"], found["files"], found["max_cost_usd"]) == (True, "claude-sonnet-5-6", 2, None)
    assert found["cost_usd"] > 0 and found["price_known"]
    for options in ({}, {"api_key": "secret"}, {"max_cost_usd": 2}):
        answer = again(**options)
        assert answer.status_code == 409 and "costs money" in answer.json()["detail"]
    assert not made and len([s for s in scans.list_all() if s.source == str(tmp_path)]) == 1

    second = again(confirm_cost=True, max_cost_usd=2, api_key="secret").json()["id"]
    _wait(second)
    assert set(made) == {("anthropic", "secret", "claude-sonnet-5-6", 2, None)}
    assert scans.get_request(second).max_cost_usd == 2


def test_a_rescan_keeps_the_limit_unless_told_otherwise(tmp_path, monkeypatch):
    _write(tmp_path, 1)
    client, first, made, again = _again(monkeypatch, tmp_path, max_cost_usd=5)
    assert client.get(f"/api/scans/{first}/rescan").json()["max_cost_usd"] == 5
    for options, limit in (({}, 5), ({"max_cost_usd": 1}, 1), ({"max_cost_usd": None}, None)):
        made.clear()
        _wait(again(confirm_cost=True, **options).json()["id"])
        assert {args[3] for args in made} == {limit}
    assert again(confirm_cost=True, max_cost_usd=0).status_code == 422


def test_a_rescan_without_ai_is_free(tmp_path, monkeypatch):
    _write(tmp_path, 1)
    client, _, made, again = _again(monkeypatch, tmp_path)
    second = again(without_ai=True).json()["id"]
    _wait(second)
    assert not made and scans.get(second).analysis_mode == "static"
    assert client.get(f"/api/scans/{second}/rescan").json()["uses_ai"] is False
    assert client.post(f"/api/scans/{second}/rescan", json={}).status_code == 202


def test_the_rescan_estimate_follows_the_settings_of_the_scan(tmp_path):
    _write(tmp_path, 6)
    (tmp_path / "test_a.py").write_text("x = 1\n")
    report = _scan(tmp_path, _client(), "per_file")

    def found(**changes):
        request = AnalyzeRequest(source="x", source_type="local", **changes)
        return ai_review.estimate_rescan(report, request, "anthropic", "claude-sonnet-5-6")
    assert found().files == 6 and found().saved_replies  # as if none of them could be reused
    assert found(max_files=2).files == 2 and found(max_files=2).cost_usd < found().cost_usd
    assert found(ai_scope="all").files == 7
    assert (found(analysis_mode="bundle").requests, found(analysis_mode="bundle").saved_replies) == (1, False)
    mixed = ai_review.estimate_rescan(report, AnalyzeRequest(source="x"), "anthropic", HAIKU, SONNET)
    assert (mixed.model, mixed.deep_model, mixed.saved_replies) == (HAIKU, SONNET, False)
    only_haiku = ai_review.estimate_rescan(report, AnalyzeRequest(source="x"), "anthropic", HAIKU)
    assert only_haiku.cost_usd < mixed.cost_usd < found().cost_usd and mixed.requests == only_haiku.requests
    report.generated_at = "2020-01-01T00:00:00+00:00"
    assert not found().saved_replies
    unknown = ai_review.estimate_rescan(report, AnalyzeRequest(source="x"), "openai", "some-model")
    assert unknown.cost_usd is None and not unknown.price_known
    assert ai_review.estimate_rescan(None, AnalyzeRequest(source="x"), "openai", "gpt-4o").cost_usd is None


# --- resuming --------------------------------------------------------------------


def test_resuming_with_ai_needs_a_yes(tmp_path, monkeypatch):
    _write(tmp_path, 2)
    client, first, made, _ = _again(monkeypatch, tmp_path, max_cost_usd=5)

    def resume(**options):
        return client.post(f"/api/scans/{first}/resume", json=options)
    found = client.get(f"/api/scans/{first}/resume").json()
    assert (found["uses_ai"], found["max_cost_usd"]) == (True, 5)
    for options in ({}, {"api_key": "secret"}, {"max_cost_usd": 2}):
        assert resume(**options).status_code == 409
    assert not made and scans.get(first).status == "completed"
    for options, limit in (({}, 5), ({"max_cost_usd": 1}, 1), ({"max_cost_usd": None}, None)):
        made.clear()
        assert resume(confirm_cost=True, api_key="secret", **options).status_code == 202
        _wait(first)
        assert {(args[1], args[3]) for args in made} == {("secret", limit)}
    assert scans.get_request(first).api_key is None


def test_resuming_without_ai_needs_no_yes(tmp_path):
    _write(tmp_path, 1)
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    first = client.post("/api/scans", json={"source": str(tmp_path), "source_type": "local", "analysis_mode": "static"}).json()["id"]
    _wait(first)
    assert client.get(f"/api/scans/{first}/resume").json()["uses_ai"] is False
    assert client.post(f"/api/scans/{first}/resume", json={}).status_code == 202
    _wait(first)


def test_the_resume_estimate_covers_what_is_left(tmp_path):
    _write(tmp_path, 6)
    report = _scan(tmp_path, _client(), "per_file", max_ai_files=4)
    [failed] = [fa for fa in report.file_analyses if fa.file_path == "m001.py"]
    failed.ai_status = "failed"
    request = AnalyzeRequest(source="x", max_files=4)
    now, old = report.generated_at, "2020-01-01T00:00:00+00:00"

    def found(own, before, stopped_at=now, request=request):
        return ai_review.estimate_resume(own, before, stopped_at, request, "anthropic", SONNET)
    everything = ai_review.estimate_rescan(report, request, "anthropic", SONNET)
    left = found(report, None)
    assert (left.files, left.only_left) == (1, True)  # and not the two files over the limit
    assert 0 < left.cost_usd < everything.cost_usd
    # A scan that never finished: the scan before it says what everything costs.
    unfinished = found(None, report)
    assert (unfinished.files, unfinished.only_left, unfinished.saved_replies) == (4, False, True)
    assert unfinished.cost_usd == everything.cost_usd and not found(None, report, old).saved_replies
    assert found(None, None).cost_usd is None
    report.generated_at = old  # its replies are gone
    assert (found(report, None).files, found(report, None).only_left) == (4, False)


# --- what counts -------------------------------------------------------------------


def test_only_the_application_counts_toward_score_controls_and_plan(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(KEY)
    report = _scan(tmp_path)
    assert report.overall_risk_score == 0
    assert not any(i.status == "fail" for c in report.checklists for i in c.items)
    assert [i.area for i in all_issues(report)] == ["tests"]
    assert "1 are in tests and documentation" in report.overall_assessment
    plan = build_plan(report)
    assert (plan.findings, plan.findings_elsewhere) == (0, 1)
    page = build_audit_report(report)
    assert "0 open findings" in page and "In tests and documentation, not counted as open" in page and "tests/test_a.py" in page


def test_files_that_could_not_be_parsed_are_named(tmp_path):
    from app.services.external_scanners import select
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "bad.py").write_text("x = 1\ndef f(:\n")
    c = _scan(tmp_path, scanners=select("codemap,ruff"),
              scanner_options={"max_file_size_kb": 500, "timeout": 60}).coverage
    assert [f.path for f in c.files_unread] == ["bad.py"] == [f.path for f in _unread(c)]
    assert "line 2: " in c.files_unread[0].reason and "Code map" in c.files_unread[0].reason


@pytest.mark.parametrize(("rule", "text", "found"), [
    ("sec-secret-000", "AKIAIOSFODNN7EXAMPLE", False),
    ("sec-secret-001", '"' + "a1" * 20 + '"', False),  # a SHA-1 hash
    ("sec-secret-001", '"' + "aB3/" * 10 + '"', True),
    ("hipaa-000", '"http://www.w3.org/2000/svg"', False),
    ("hipaa-000", '"http://schemas.xmlsoap.org/soap/envelope/"', False),
    ("hipaa-000", '"http://host.docker.internal:8000/"', False),
    ("hipaa-000", '"http://api.example.com/v1"', False),
    ("hipaa-000", '"http://localhost:8000"', False),
    ("hipaa-000", '"http://api.clinic.test/v1"', True),
    ("hipaa-000", '"http://example.com.clinic.test/v1"', True),
    ("hipaa-004", 'print(f"{graphic} {adobe}")', False),
    ("hipaa-004", 'catalog.find(ssn)', False),
    ("hipaa-004", 'logger.info("ssn %s", ssn)', True),
    ("hipaa-004", 'log.info(patient_name)', True),
    ("pci-006", 'print("expand", company)', False),
    ("pci-006", 'logger.info(card_number)', True),
])
def test_rules_do_not_fire_on_lookalikes(rule, text, found):
    from app.services.scanner_common import scan_rules
    rules_store.get_all_rules()
    assert any(i.rule_id == rule for i in scan_rules("a.py", "Python", text)) is found
