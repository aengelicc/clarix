"""Runs small sample applications against the real AI, to see how well the review across files works.

Each sample comes twice: with a mistake that shows only when two files are
compared, and without it. `expected.json` names the two places. A sample counts
as found when one AI finding names both of them.
"""
import json
from collections.abc import Callable, Iterator
from pathlib import Path

from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.models import Issue, ProjectReport
from app.services import ai_review
from app.services.analyzer import CodeAnalyzer
from app.services.compare import path_of
from app.services.external_scanners import select
from app.services.file_utils import discover_files, estimate_tokens
from app.services.llm import LLMClient
from app.services.sarif import all_issues
from app.services.topic_review import blocks_of

SAMPLES = Path(__file__).parent.parent.parent / "tests" / "samples" / "cross_file"


class ExpectedPlace(BaseModel):
    file: str
    function: str = ""  # empty: anywhere in the file


class Expected(BaseModel):
    about: str
    places: list[ExpectedPlace]


class SampleResult(BaseModel):
    sample: str
    bad: bool  # the version with the mistake
    reported: bool
    others: int = 0  # findings that name more than one place, about something else
    disputed: bool = False  # the second look disputes the finding
    problems: list[str] = Field(default_factory=list)  # what the AI did not answer


class Counting(LLMClient):
    """Sends nothing. Counts what would be sent, to estimate the cost."""

    def __init__(self, provider: str, model: str):
        super().__init__(provider, "not used", model)
        self.sent = self.tokens = 0

    def _init_client(self) -> None:
        pass

    def _call_llm(self, system_prompt: str, user_prompt: str) -> str:
        self.sent += 1
        self.tokens += estimate_tokens(system_prompt + user_prompt)
        return '{"issues": [], "answers": [], "summary": "", "project_level_issues": [], "overall_assessment": "None."}'


def samples(root: Path) -> Iterator[tuple[str, bool, Path, Expected]]:
    found = sorted(root.glob("*/expected.json"))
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
        return any(file == place.file and (not place.function or any(
            b.name == place.function and line and b.start <= line <= b.end for b in blocks)) for file, line in places)
    return all(names(p) for p in expected.places)


def estimate(root: Path, provider: str, model: str) -> tuple[int, float | None]:
    """(requests, dollars) for all samples. Serious findings get one more request each."""
    llm = Counting(provider, model)
    count = 0
    for _, bad, folder, _ in samples(root):
        scan(folder, llm)
        count += bad  # the second look at the finding that is expected
    requests = llm.sent + count
    return requests, ai_review.estimated_cost(model, llm.tokens + count * 1500, requests)


def run(root: Path, llm: LLMClient, on_result: Callable[[SampleResult], None] = lambda _: None) -> list[SampleResult]:
    results = []
    for name, bad, folder, expected in samples(root):
        report = scan(folder, llm)
        across = [i for i in all_issues(report) if i.source == "llm" and i.other_places]
        hits = [i for i in across if names_both(i, folder, expected)]
        assert report.coverage
        ai = report.coverage.ai
        problems = [f"{f.path}: {f.reason}" for f in [*ai.files_failed, *ai.files_not_reviewed]]
        problems += [f"{s.name}: {s.problem}" for s in ai.steps if s.problem]
        results.append(SampleResult(
            sample=name, bad=bad, reported=bool(hits), others=len(across) - len(hits), problems=problems,
            disputed=bool(hits) and all(i.second_look and i.second_look.verdict == "disputed" for i in hits)))
        on_result(results[-1])
    return results
