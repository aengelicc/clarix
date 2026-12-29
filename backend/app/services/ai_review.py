"""What an AI review sends, and what it costs.

Files are reviewed one by one. A long file is sent in parts, and a part is
sent in halves when the reply about it did not fit.
"""
import threading
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel

from app.core.areas import left_out_of_ai
from app.core.config import settings
from app.core.models import (
    SEVERITY_ORDER,
    AIModelUsage,
    AnalyzeRequest,
    Category,
    FileAnalysis,
    ProjectReport,
    Severity,
)

# Change this with the review prompt. Saved replies to another prompt are not used.
PROMPT_VERSION = 3

# US dollars for a million input and output tokens, checked on 2026-12-25 at
# https://platform.claude.com/docs/en/about-claude/pricing and
# https://developers.openai.com/api/docs/models/gpt-4o. A dated model ID, such as
# claude-haiku-4-5-20251001, has the price of the name that it starts with.
_PRICES = {
    "claude-haiku-5-5": (0.10, 0.50),  # for prompts up to 100,000 tokens
    "claude-haiku-4-5": (1, 5),
    "claude-sonnet-5-6": (2, 10),
    "claude-sonnet-5-5": (2, 10),
    "claude-sonnet-5": (2, 10),
    "claude-sonnet-4-6": (3, 15),
    "claude-opus-5-6": (4, 20),
    "claude-opus-5-5": (4, 20),
    "claude-opus-5": (5, 25),
    "claude-opus-4-8": (5, 25),
    "claude-opus-4-7": (5, 25),
    "claude-opus-4-6": (5, 25),
    "gpt-4o": (2.50, 10),
}
_NOT_THESE = ("gpt-4o-",)  # gpt-4o-mini and others with their own prices

# Offered next to the model that the server is set to.
MODELS = {
    "anthropic": {"claude-haiku-5-5": "Claude Haiku 5.5", "claude-sonnet-5-6": "Claude Sonnet 5.6",
                  "claude-opus-5-6": "Claude Opus 5.6"},
    "openai": {},
}
# A cheap model for the files one by one, which is most of the text, and a stronger
# one for what needs more than one file.
MIXES = {"anthropic": [("claude-haiku-5-5", "claude-sonnet-5-6")], "openai": []}

# For estimates. Models from Claude 4.7 on count about 30% more tokens for the
# same text, and think before they answer, which is billed as output.
_PROMPT_TOKENS = 1000
_LINE_NUMBERS_AND_CODE = 1.4  # tokens for each token that estimate_tokens() counts
_REPLY_TOKENS = (250, 0.15, 2000)  # at least, for each token of the prompt, and at most
_TOPICS = 12  # see topic_review.ALL_TOPICS and design_review
_SECOND_LOOK_TOKENS = 6000  # of code, more or less
BUNDLE_TOKENS = 150_000  # of code in the one request of bundle mode, which leaves room for the prompt and the reply

LIMIT_REACHED = "the spending limit was reached"


class SpendingLimitReached(Exception):
    """The scan has cost as much as the person allowed."""


def _is_new(model: str) -> bool:
    return model.startswith(("claude-haiku-5", "claude-sonnet-5", "claude-opus-5", "claude-opus-4-7", "claude-opus-4-8"))


def price(model: str) -> tuple[float, float] | None:
    if model.startswith(_NOT_THESE) and not model.startswith("gpt-4o-20"):
        return None
    known = [name for name in _PRICES if model == name or model.startswith(f"{name}-20")]
    return _PRICES[known[0]] if known else None


def cost(model: str, input_tokens: float, output_tokens: float) -> float | None:
    prices = price(model)
    return (input_tokens * prices[0] + output_tokens * prices[1]) / 1e6 if prices else None


def _reply_tokens(model: str, tokens: float, requests: int, deeper: bool = False) -> float:
    """For one reply, on average. A short file gets a short reply. `deeper` is for the checks that need more than one file.

    Fits the runs that were measured on 2026-12-28 with prompts of 750 to 950 tokens on average. Claude Sonnet 5.6
    wrote about 530 tokens for a file and 850 for a deeper check. Claude Haiku 5.5 wrote 1,500 to 1,900, because it
    thought longer. Other new models are taken to be like Sonnet.
    """
    least, share, most = _REPLY_TOKENS
    reply = min(least + share * tokens / max(requests, 1), most) * (1.5 if _is_new(model) else 1)
    if model.startswith("claude-haiku-5"):
        return reply + 1100
    return reply + (300 if deeper and _is_new(model) else 0)


def estimated_cost(model: str, tokens: float, requests: int, deeper: bool = False) -> float | None:
    """For requests that estimate_tokens() counted `tokens` for."""
    return cost(model, tokens * (1.3 if _is_new(model) else 1), requests * _reply_tokens(model, tokens, requests, deeper))


def describe_models(metadata: dict[str, Any]) -> str:
    """The models of a report in words."""
    files, deep = str(metadata.get("llm_model")), metadata.get("llm_deep_model")
    if effort := metadata.get("llm_file_effort"):
        files += f" ({effort} effort)"
    return f"{files} for single files and {deep} for the deeper checks" if deep else files


class Usage:
    """What one scan has used so far, with one or more models. Replies read back from disk are free and not counted."""

    def __init__(self, model: str, max_cost_usd: float | None = None):
        self.max_cost_usd = max_cost_usd
        self._first = model
        self._by_model = {model: AIModelUsage(model=model)}
        self._lock = threading.Lock()

    def add(self, input_tokens: int, output_tokens: int, model: str | None = None) -> None:
        name = model or self._first
        with self._lock:
            used = self._by_model.setdefault(name, AIModelUsage(model=name))
            used.requests += 1
            used.input_tokens += input_tokens
            used.output_tokens += output_tokens

    @property
    def models(self) -> list[AIModelUsage]:
        with self._lock:
            return [u.model_copy(update={"cost_usd": cost(u.model, u.input_tokens, u.output_tokens)}) for u in self._by_model.values()]

    @property
    def requests(self) -> int:
        return sum(u.requests for u in self.models)

    @property
    def input_tokens(self) -> int:
        return sum(u.input_tokens for u in self.models)

    @property
    def output_tokens(self) -> int:
        return sum(u.output_tokens for u in self.models)

    @property
    def cost_usd(self) -> float | None:
        """None when the price of one of the models is not known."""
        return add_costs(u.cost_usd for u in self.models)

    def check_limit(self) -> None:
        if self.max_cost_usd is not None and (self.cost_usd or 0) >= self.max_cost_usd:
            raise SpendingLimitReached


def add_costs(costs: Iterable[float | None]) -> float | None:
    """None when one of them is not known."""
    total = 0.0
    for c in costs:
        if c is None:
            return None
        total += c
    return total


def split(content: str, max_tokens: int) -> list[tuple[int, str]]:
    """Cut a long text into parts of at most `max_tokens`, as (number of the first line, text).

    A part ends before a line that starts a new block (no indentation, after
    an empty line) if there is one in its last third.
    """
    limit = max_tokens * 4  # estimate_tokens() counts four characters as a token
    if len(content) <= limit:
        return [(1, content)]
    lines = content.splitlines(keepends=True)
    parts, start, size, i = [], 0, 0, 0
    while i < len(lines):
        if size + len(lines[i]) > limit and i > start:
            earliest = start + max(1, (i - start) * 2 // 3)
            cut = next((n for n in range(i, earliest, -1)
                        if lines[n][:1].strip() and not lines[n - 1].strip()), i)
            parts.append((start + 1, "".join(lines[start:cut])))
            start = i = cut
            size = 0
            continue
        size += len(lines[i])
        i += 1
    parts.append((start + 1, "".join(lines[start:])))
    # A single line can be longer than a part, in minified code. Its start has to do.
    return [(first, text[:limit]) for first, text in parts]


def halves(first_line: int, text: str) -> list[tuple[int, str]]:
    """Two parts of about the same number of lines, or none when there is one line."""
    lines = text.splitlines(keepends=True)
    middle = len(lines) // 2
    if not middle:
        return []
    return [(first_line, "".join(lines[:middle])), (first_line + middle, "".join(lines[middle:]))]


def _too_large(fa: FileAnalysis, max_kb: int | None) -> bool:
    return bool(max_kb and fa.size_bytes > max_kb * 1024)


def wanted(files: Iterable[FileAnalysis], everything: bool = False) -> list[FileAnalysis]:
    """The files that an AI review is about, those with the worst security findings first."""
    def rank(fa: FileAnalysis) -> int:
        return -max((SEVERITY_ORDER.index(i.severity.value) for i in fa.issues
                     if i.category == Category.SECURITY and i.source != "llm"), default=0)

    return sorted((fa for fa in files if fa.analyzed and (everything or not left_out_of_ai(fa.file_path))), key=rank)


class AIModel(BaseModel):
    """One model for the whole AI review, or two that share the work."""
    provider: str
    model: str
    deep_model: str | None = None  # for what needs more than one file, when that is another model
    label: str
    price_known: bool = True  # without a price there is no cost estimate and no spending limit


def models(provider: str, default: str, default_deep: str | None = None) -> list[AIModel]:
    """What there is to choose from, starting with the server's own."""
    names = MODELS.get(provider, {})

    def label(model: str, deep: str | None) -> str:
        name = names.get(model, model)
        return f"{name}, with {names.get(deep, deep)} for the deeper checks" if deep else name
    own = (default, default_deep if default_deep != default else None)
    pairs: list[tuple[str, str | None]] = [own, *MIXES.get(provider, []), *((m, None) for m in names)]
    if own[1]:
        pairs.append((default, None))
    return [AIModel(provider=provider, model=m, deep_model=deep, label=label(m, deep),
                    price_known=price(m) is not None and (deep is None or price(deep) is not None))
            for m, deep in dict.fromkeys(pairs)]


class AIReviewOption(AIModel):
    current: bool = False  # what this report was made with, so that its replies are reused
    files: int
    requests: int
    input_tokens: int
    output_tokens: int
    cost_usd: float | None = None  # None when Clarix does not know the price
    old_findings: int = 0  # of the AI from earlier scans, that can be checked again. Part of the requests and the cost


class AIReviewEstimate(BaseModel):
    """What it takes to review the rest of the application code."""
    files: int  # of the application, that an AI review can read
    files_reviewed: int
    left_out: dict[str, int]  # by kind: tests, docs, data
    too_large: int = 0
    across_files_left: bool = False  # the comparison of related code or the second look is not complete
    options: list[AIReviewOption]


def _across_files(report: ProjectReport, files: list[FileAnalysis]) -> tuple[bool, list[int], list[int]]:
    """What the review across files still has to do: (whether anything), tokens of each comparison, and of each second look."""
    if not settings.cross_file_review_enabled:
        return False, [], []
    steps = report.coverage.ai.steps if report.coverage else []
    known = report.metadata.get("ai_prompt") == PROMPT_VERSION
    left = [s for s in steps if s.failed or s.problem == LIMIT_REACHED]
    size = round(min(settings.topic_review_tokens, sum(fa.token_count for fa in files) * _LINE_NUMBERS_AND_CODE))
    topics = [size] * (sum(s.id.startswith("topic:") for s in left) if known else _TOPICS)
    looks: dict[str, int] = {}
    for fa in files:
        if n := sum(i.severity in (Severity.CRITICAL, Severity.HIGH) and not i.second_look for i in fa.issues):
            looks[fa.file_path] = n
    requests = sum(-(-n // 5) for n in looks.values()) if not known or any(s.id == "second-look" for s in left) else 0
    return not known or bool(left), topics, [_SECOND_LOOK_TOKENS] * min(requests, settings.second_look_max_findings)


class RescanEstimate(BaseModel):
    """What scanning the same code again with the same settings, or resuming a scan, can cost."""
    uses_ai: bool
    provider: str = ""
    model: str = ""
    deep_model: str | None = None  # for what needs more than one file, when that is another model
    max_cost_usd: float | None = None  # the limit of the earlier scan
    price_known: bool = False
    saved_replies: bool = False  # code that has not changed is not paid for again
    only_left: bool = False  # the numbers are for what the scan has not done yet, and not for everything
    # None when there is no report to count from.
    files: int | None = None
    requests: int | None = None
    cost_usd: float | None = None
    old_findings: int = 0  # of the AI from earlier scans, to check again. Part of the numbers above
    old_findings_cost_usd: float | None = None


def _replies_kept(report: ProjectReport) -> bool:
    return _still_saved(report.generated_at)


def _still_saved(since: str) -> bool:
    """Whether AI replies from that time can still be reused."""
    return settings.llm_cache_enabled and datetime.now(UTC) - timedelta(seconds=settings.llm_cache_ttl_seconds) < _date(since)


def estimate_rescan(report: ProjectReport | None, request: AnalyzeRequest, provider: str, model: str,
                    deep_model: str | None = None) -> RescanEstimate:
    """For a scan with AI. Counts from the earlier report, as if no reply could be reused."""
    # A spending limit needs the price of both, also in bundle mode, where the first one does everything.
    known = price(model) is not None and (not deep_model or price(deep_model) is not None)
    if deep_model == model or request.analysis_mode == "bundle":
        deep_model = None
    found = RescanEstimate(uses_ai=True, provider=provider, model=model, deep_model=deep_model,
                           max_cost_usd=request.max_cost_usd, price_known=known)
    if report is None:
        return found
    found.saved_replies = (_replies_kept(report) and report.metadata.get("llm_model") == model
                           and report.metadata.get("llm_deep_model") == deep_model
                           and report.metadata.get("ai_prompt") == (None if request.analysis_mode == "bundle" else PROMPT_VERSION))
    everything = request.ai_scope == "all"
    max_kb, max_files = request.max_file_size_kb or settings.max_file_size_kb, request.max_files or settings.max_files
    if request.analysis_mode == "bundle":
        fits = [fa.token_count for fa in wanted(report.file_analyses, everything)
                if fa.token_count <= settings.max_file_tokens and not _too_large(fa, max_kb)][:max_files]
        found.files, found.requests = len(fits), 1 if fits else 0
        found.cost_usd = estimated_cost(model, min(sum(fits), BUNDLE_TOKENS) + _PROMPT_TOKENS, 1) if fits else 0
        return found
    as_new = report.model_copy(update={
        "metadata": {**report.metadata, "ai_prompt": None},
        "file_analyses": [fa.model_copy(update={"issues": [i.model_copy(update={"second_look": None}) for i in fa.issues]})
                          for fa in report.file_analyses],
    })
    option = estimate(as_new, provider, model, deep_model, everything=everything, max_kb=max_kb, max_files=max_files).options[0]
    found.files, found.requests, found.cost_usd = option.files, option.requests, option.cost_usd
    return found


def estimate_resume(report: ProjectReport | None, earlier: ProjectReport | None, stopped_at: str, request: AnalyzeRequest,
                    provider: str, model: str, deep_model: str | None = None) -> RescanEstimate:
    """For a scan with AI. A scan that never finished has no report, so the scan before it has to do, as if nothing was reused."""
    found = estimate_rescan(report or earlier, request, provider, model, deep_model)
    if report is None:
        found.saved_replies = _still_saved(stopped_at)
    elif found.saved_replies and request.analysis_mode != "bundle":
        option = estimate(report, provider, model, deep_model, everything=request.ai_scope == "all",
                          max_kb=request.max_file_size_kb, max_files=request.max_files or settings.max_files).options[0]
        found.only_left = True
        found.files, found.requests, found.cost_usd = option.files, option.requests, option.cost_usd
    return found


def estimate(report: ProjectReport, provider: str, default_model: str, default_deep: str | None = None, *, everything: bool = False,
             max_kb: int | None = None, max_files: int | None = None) -> AIReviewEstimate:
    """The first option is the setup that is given, and each cost is for all the models of an option.

    `everything` adds tests, documentation and data. `max_files` limits the files that are read one by one.
    """
    analyzed = [fa for fa in report.file_analyses if fa.analyzed]
    app = wanted(analyzed, everything)
    readable = [fa for fa in app if not _too_large(fa, max_kb or settings.max_file_size_kb)]
    ai = report.coverage.ai if report.coverage else None
    reusable = _replies_kept(report) and report.metadata.get("ai_prompt") == PROMPT_VERSION

    left, topics, looks = _across_files(report, readable)
    used = {u.model: u for u in ai.models} if ai else {}
    ran, ran_deep = report.metadata.get("llm_model"), report.metadata.get("llm_deep_model") or report.metadata.get("llm_model")
    if ai and not used and ran:  # a report from before two models could share the work
        used[ran] = AIModelUsage(model=ran, requests=ai.requests, output_tokens=ai.output_tokens)

    def part(model: str, tokens: float, requests: int, deeper: bool = False) -> tuple[int, float, float]:
        """(requests, input tokens, output tokens) for one of the models."""
        measured = used.get(model)
        reply = measured.output_tokens / measured.requests if measured and measured.requests >= 10 else _reply_tokens(
            model, tokens, requests, deeper)
        return requests, tokens * (1.3 if _is_new(model) else 1), requests * reply

    each = _PROMPT_TOKENS + (settings.cross_file_context_max_tokens if settings.cross_file_context_enabled else 0)
    options = []
    for choice in models(provider, default_model, default_deep):
        deep = choice.deep_model or choice.model
        same_files = reusable and ran == choice.model
        current = same_files and ran_deep == deep  # other findings in the files lead to other questions about them
        rest = [fa for fa in readable[:max_files] if not (same_files and fa.ai_status == "reviewed")]
        requests = sum(-(-fa.token_count // settings.max_file_tokens) for fa in rest)
        across = [*topics, *looks] if current else [*topics, *looks] or [settings.topic_review_tokens] * _TOPICS
        parts = [(choice.model, *part(choice.model, sum(fa.token_count for fa in rest) * _LINE_NUMBERS_AND_CODE + requests * each, requests)),
                 (deep, *part(deep, sum(tokens + _PROMPT_TOKENS for tokens in across), len(across), deeper=True))]
        options.append(AIReviewOption(
            **choice.model_dump(), current=current, files=len(rest), requests=sum(p[1] for p in parts),
            input_tokens=round(sum(p[2] for p in parts)), output_tokens=round(sum(p[3] for p in parts)),
            cost_usd=add_costs(cost(m, sent, received) for m, _, sent, received in parts),
        ))
    return AIReviewEstimate(
        files=len(readable), files_reviewed=sum(fa.ai_status == "reviewed" for fa in readable),
        left_out={} if everything else count_left_out(analyzed), too_large=len(app) - len(readable),
        across_files_left=left and any(fa.ai_status == "reviewed" for fa in readable), options=options,
    )


def _date(text: str) -> datetime:
    try:
        found = datetime.fromisoformat(text)
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    return found if found.tzinfo else found.replace(tzinfo=UTC)


def count_left_out(files: Iterable[FileAnalysis]) -> dict[str, int]:
    kinds = [left_out_of_ai(fa.file_path) for fa in files]
    return {kind: kinds.count(kind) for kind in ("tests", "docs", "data") if kind in kinds}


def merge(replies: list[dict[str, Any]]) -> dict[str, Any]:
    """One result from the replies about the parts of a file."""
    summaries = [str(r.get("summary") or "").strip() for r in replies]
    return {"issues": [i for r in replies for i in r["issues"]], "summary": " ".join(s for s in summaries if s)}
