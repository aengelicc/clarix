"""Measures how a running application copes with more and more users.

The requests are made by Vegeta. Each step keeps a number of simulated users
busy: every one sends a request, waits for the reply, and sends the next.

A load test can take a server down, so it only goes to hosts that the owner of
this Clarix server allowed, it never follows redirects to others, it only
reads (GET), and it stops when most requests fail.
"""
import csv
import json
import math
import tempfile
import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.config import settings
from app.services.processes import ProcessError, execute, find_program

INSTALL = "brew install vegeta, or download it from https://github.com/tsenart/vegeta/releases"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
_REQUEST_TIMEOUT = 10  # seconds
_GIVE_UP_AT = 0.5  # share of failed requests that ends the test


class LoadTestError(Exception):
    """The test cannot be done. The message is safe to show."""


class LoadTestRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=20)
    users: list[int] = Field(default=[1, 5, 10, 25, 50], min_length=1, max_length=8)
    seconds: int = Field(default=10, ge=1, le=60, description="Length of each step")
    max_p95_ms: int = Field(default=500, ge=1, description="95% of the replies must be at least this fast")
    max_error_percent: float = Field(default=1, ge=0, le=100)
    headers: dict[str, str] = Field(default_factory=dict, description="Such as a session cookie. Never saved.")

    @field_validator("urls")
    @classmethod
    def _web_addresses(cls, urls: list[str]) -> list[str]:
        for url in urls:
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError(f"Not a web address: {url}")
            if parts.username or parts.password:
                raise ValueError("Send a login as a header, not in the address.")
        return list(dict.fromkeys(urls))

    @model_validator(mode="after")
    def _steps(self) -> Self:
        if any(n < 1 or n > settings.load_test_max_users for n in self.users):
            raise ValueError(f"The number of users must be between 1 and {settings.load_test_max_users}.")
        self.users = sorted(set(self.users))
        return self


class Speed(BaseModel):
    requests: int
    per_second: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    errors: int  # no reply, or a status of 400 and up
    error_percent: float
    within_limits: bool


class PageSpeed(Speed):
    url: str


class Step(Speed):
    users: int
    pages: list[PageSpeed]
    statuses: dict[str, int]  # "200", or the reason that there was no reply


class LoadTestResult(BaseModel):
    started_at: str
    urls: list[str]
    seconds: int
    max_p95_ms: int
    max_error_percent: float
    tool: str
    steps: list[Step] = Field(default_factory=list)
    users_within_limits: int = 0  # the largest step up to which every step was within the limits
    passed: bool = False  # every step was
    notes: list[str] = Field(default_factory=list)


def check_hosts(urls: Iterable[str], allowed: Iterable[str]) -> None:
    names = {h.strip().lower() for h in allowed if h.strip()}
    for url in urls:
        host = (urlsplit(url).hostname or "").lower()
        if host not in names:
            raise LoadTestError(
                f"Load tests of {host} are not allowed. Only test systems that you own. "
                "To allow a host, add it to LOAD_TEST_HOSTS on the Clarix server."
            )


def hosts_from_settings() -> list[str]:
    return (settings.load_test_hosts or "").split(",")


def _percentile(ordered: list[float], share: float) -> float:
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def _measure(replies: list[tuple[float, bool]], seconds: float, request: LoadTestRequest) -> dict:
    times = sorted(t for t, _ in replies)
    errors = sum(not ok for _, ok in replies)
    percent = 100 * errors / len(times)
    p95 = _percentile(times, 0.95)
    return {
        "requests": len(times), "per_second": round(len(times) / seconds, 1), "errors": errors,
        "p50_ms": round(_percentile(times, 0.5), 1), "p95_ms": round(p95, 1), "p99_ms": round(_percentile(times, 0.99), 1),
        "max_ms": round(times[-1], 1), "error_percent": round(percent, 2),
        "within_limits": p95 <= request.max_p95_ms and percent <= request.max_error_percent,
    }


def _reason(error: str) -> str:
    text = error.lower()
    for sign, reason in (("timeout", "Timed out"), ("deadline exceeded", "Timed out"), ("refused", "Connection refused"),
                         ("no such host", "Unknown host"), ("certificate", "Certificate not trusted"),
                         ("reset", "Connection closed"), ("eof", "Connection closed")):
        if sign in text:
            return reason
    return "No reply"


def _read_step(file: Path, users: int, request: LoadTestRequest) -> Step:
    replies: dict[str, list[tuple[float, bool]]] = defaultdict(list)
    statuses: Counter[str] = Counter()
    first, last = math.inf, 0.0
    with open(file, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.reader(f):
            sent, status, took, error, url = float(row[0]), int(row[1]), float(row[2]), row[5], row[10]
            first, last = min(first, sent), max(last, sent + took)
            replies[url].append((took / 1e6, 200 <= status < 400))
            statuses[str(status) if status else _reason(error)] += 1
    if not replies:
        raise LoadTestError("The load test sent no requests.")
    seconds = max((last - first) / 1e9, 0.001)
    return Step(
        users=users, statuses=dict(statuses.most_common()),
        pages=[PageSpeed(url=url, **_measure(r, seconds, request)) for url, r in replies.items()],
        **_measure([x for r in replies.values() for x in r], seconds, request),
    )


def _notes(result: LoadTestResult, planned: list[int]) -> list[str]:
    notes = []
    statuses = Counter[str]()
    for step in result.steps:
        statuses.update(step.statuses)
    total = sum(statuses.values())
    redirects = sum(n for s, n in statuses.items() if s.startswith("3"))
    if redirects:
        notes.append(f"{redirects:,} of {total:,} replies were redirects, which were not followed. "
                     "A page behind a login needs a header such as a session cookie.")
    refused = sum(statuses[s] for s in ("401", "403"))
    if refused:
        notes.append(f"{refused:,} of {total:,} replies said that access is denied.")
    if statuses["429"]:
        notes.append(f"{statuses['429']:,} replies said that there were too many requests, so a rate limit was measured.")
    failed = {s: n for s, n in statuses.items() if not s.startswith(("2", "3"))}
    if failed:
        notes.append("Failed requests: " + ", ".join(f"{s} ({n:,})" for s, n in failed.items()) + ".")
    if len(result.steps) < len(planned):
        notes.append(f"The larger steps were left out because most requests failed at the step with {result.steps[-1].users}.")
    return notes


def run(request: LoadTestRequest, allowed_hosts: Iterable[str], cancel: threading.Event | None = None,
        on_progress: Callable[[str, int, int], None] | None = None) -> LoadTestResult:
    """Run every step. Raises LoadTestError, or Cancelled."""
    check_hosts(request.urls, allowed_hosts)
    vegeta = find_program("vegeta")
    if not vegeta:
        raise LoadTestError(f"Load tests need Vegeta, which is not installed. Install it with: {INSTALL}")
    result = LoadTestResult(
        started_at=datetime.now(UTC).isoformat(timespec="seconds"), urls=request.urls, seconds=request.seconds,
        max_p95_ms=request.max_p95_ms, max_error_percent=request.max_error_percent, tool="Vegeta",
    )
    with tempfile.TemporaryDirectory(prefix="clarix_load_", ignore_cleanup_errors=True) as temp:
        work = Path(temp).resolve()
        # A file rather than arguments, which other users of this machine could read.
        targets = work / "targets.json"
        targets.write_text("".join(
            json.dumps({"method": "GET", "url": u, "header": {k: [v] for k, v in request.headers.items()}}) + "\n"
            for u in request.urls
        ), encoding="utf-8")
        raw, table = work / "result.bin", work / "result.csv"
        for n, users in enumerate(request.users):
            if on_progress:
                on_progress(f"Testing with {users} user{'' if users == 1 else 's'}", n, len(request.users))
            attack = [vegeta, "attack", "-format=json", f"-targets={targets}", "-rate=0", f"-workers={users}",
                      f"-max-workers={users}", f"-duration={request.seconds}s", f"-timeout={_REQUEST_TIMEOUT}s",
                      "-redirects=-1", "-max-body=0", f"-output={raw}"]
            try:
                for command in (attack, [vegeta, "encode", "-to=csv", f"-output={table}", str(raw)]):
                    if execute(command, work, request.seconds + _REQUEST_TIMEOUT + 60, cancel):
                        raise LoadTestError("Vegeta stopped with an error.")
            except (ProcessError, OSError) as e:
                raise LoadTestError(f"Vegeta did not finish: {e if isinstance(e, ProcessError) else type(e).__name__}") from e
            step = _read_step(table, users, request)
            result.steps.append(step)
            if step.error_percent > 100 * _GIVE_UP_AT:
                break
    for step in result.steps:
        if not step.within_limits:
            break
        result.users_within_limits = step.users
    result.passed = result.users_within_limits == request.users[-1]
    result.notes = _notes(result, request.users)
    return result
