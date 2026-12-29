"""Runs small sample applications against the real AI, to see how well it reviews code.

Each sample comes twice: with a mistake, and without it. `expected.json` names
the places where the mistake shows. With two places, it shows only when files
are compared, and a sample counts as found when one AI finding names both of
them. With one place, a finding also has to use one of the `words`, because it
could be about something else in the same function.
"""
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.models import Category, Issue, ProjectReport, Severity
from app.services import ai_review
from app.services.analyzer import CodeAnalyzer
from app.services.compare import path_of
from app.services.external_scanners import select
from app.services.file_utils import discover_files, estimate_tokens
from app.services.llm import LLMClient
from app.services.sarif import all_issues
from app.services.topic_review import blocks_of

SAMPLES = Path(__file__).parent.parent.parent / "tests" / "samples"


class ExpectedPlace(BaseModel):
    file: str
    function: str = ""  # empty: anywhere in the file
    or_files: list[str] = Field(default_factory=list)  # that show the same, so naming one of them is as good


class Expected(BaseModel):
    about: str
    places: list[ExpectedPlace]
    words: list[str] = Field(default_factory=list)  # regular expressions, for a mistake in one place

    @property
    def across_files(self) -> bool:
        return len(self.places) > 1


class Reported(BaseModel):
    """An AI finding, so that a person can judge it."""
    about_the_mistake: bool
    severity: Severity
    file: str
    line: int | None = None
    description: str


class SampleResult(BaseModel):
    sample: str
    bad: bool  # the version with the mistake
    reported: bool
    across_files: bool = True
    others: int = 0  # about something else: those that name more than one place, or those that are critical or high
    disputed: bool = False  # the second look disputes the finding
    problems: list[str] = Field(default_factory=list)  # what the AI did not answer
    findings: list[Reported] = Field(default_factory=list)  # the ones that `reported` and `others` are about


class Counting(LLMClient):
    """Sends nothing. Counts what would be sent, to estimate the cost. The reply to a prompt is saved, so it is sent once."""

    def __init__(self, provider: str, model: str):
        super().__init__(provider, "not used", model)
        self.sent = self.tokens = 0
        self._seen: set[tuple[str, str]] = set()

    def _init_client(self) -> None:
        pass

    def _call_llm(self, system_prompt: str, user_prompt: str) -> str:
        if (system_prompt, user_prompt) not in self._seen:
            self._seen.add((system_prompt, user_prompt))
            self.sent += 1
            self.tokens += estimate_tokens(system_prompt + user_prompt)
        return '{"issues": [], "answers": [], "summary": "", "project_level_issues": [], "overall_assessment": "None."}'


def samples(root: Path) -> Iterator[tuple[str, bool, Path, Expected]]:
    found = sorted(root.rglob("expected.json"))
    if not found:
        raise ValueError(f"There are no samples in {root}. They come with the source code of Clarix, not with an installed "
                         "copy. Use --samples to name their folder.")
    for file in found:
        expected = Expected(**json.loads(file.read_text(encoding="utf-8")))
        for kind in ("bad", "good"):
            yield file.parent.name, kind == "bad", file.parent / kind, expected


def scan(folder: Path, llm: LLMClient) -> ProjectReport:
    discovery = discover_files(str(folder), max_file_size_kb=settings.max_static_file_size_kb)
    analyzer = CodeAnalyzer(llm, cross_file_context=True, cross_file_review=True, scanners=select("codemap,routes"), scanner_options={
        "max_file_size_kb": settings.max_static_file_size_kb, "timeout": settings.scanner_timeout_seconds})
    return analyzer.analyze_repo(str(folder), discovery.files, folder.name, "local", mode="per_file", discovery=discovery)


def names_both(issue: Issue, folder: Path, expected: Expected) -> bool:
    """Whether a finding is about all the places where the mistake shows."""
    places = [(path_of(issue), issue.line), *((p.file, p.line) for p in issue.other_places)]

    def names(place: ExpectedPlace) -> bool:
        blocks = blocks_of(place.file, (folder / place.file).read_text(encoding="utf-8"))
        return any(file in place.or_files or file == place.file and (not place.function or any(
            b.name == place.function and line and b.start <= line <= b.end for b in blocks)) for file, line in places)
    return all(names(p) for p in expected.places)


def _about(issue: Issue, folder: Path, expected: Expected) -> bool:
    """Whether a finding is about the mistake of a sample."""
    if not names_both(issue, folder, expected):
        return False
    text = f"{issue.description} {issue.recommendation}"
    return expected.across_files or (issue.category in (Category.SECURITY, Category.BUG)
                                     and any(re.search(w, text, re.IGNORECASE) for w in expected.words))


def estimate(root: Path, provider: str, model: str, deep_model: str | None = None) -> tuple[int, float | None]:
    """(requests, dollars) for all samples. Serious findings get a second look, which was about two requests for each folder."""
    deeper = Counting(provider, deep_model or model)
    llm = Counting(provider, model)
    llm.deep = deeper  # also with one model, because its deeper checks get longer replies
    for _, _, folder, _ in samples(root):
        scan(folder, llm)
        deeper.sent += 2
        deeper.tokens += 2 * 1500
    return llm.sent + deeper.sent, ai_review.add_costs([
        ai_review.estimated_cost(llm.model, llm.tokens, llm.sent),
        ai_review.estimated_cost(deeper.model, deeper.tokens, deeper.sent, deeper=True)])


def run(root: Path, llm: LLMClient, on_result: Callable[[SampleResult], None] = lambda _: None) -> list[SampleResult]:
    results = []
    for name, bad, folder, expected in samples(root):
        report = scan(folder, llm)
        reported = [i for i in all_issues(report) if i.source == "llm" and (i.other_places or not expected.across_files)]
        hits = [i for i in reported if _about(i, folder, expected)]
        others = [i for i in reported if i not in hits and (expected.across_files or i.severity in (Severity.CRITICAL, Severity.HIGH))]
        assert report.coverage
        ai = report.coverage.ai
        problems = [f"{f.path}: {f.reason}" for f in [*ai.files_failed, *ai.files_not_reviewed]]
        problems += [f"{s.name}: {s.problem}" for s in ai.steps if s.problem]
        results.append(SampleResult(
            sample=name, bad=bad, reported=bool(hits), across_files=expected.across_files, others=len(others), problems=problems,
            findings=[Reported(about_the_mistake=i in hits, severity=i.severity, file=path_of(i), line=i.line, description=i.description)
                      for i in [*hits, *others]],
            disputed=bool(hits) and all(i.second_look and i.second_look.verdict == "disputed" for i in hits)))
        on_result(results[-1])
    return results
