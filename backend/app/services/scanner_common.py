"""Runs the rules of `rules_store` on one file."""
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache

import regex

from app.core.models import Category, Issue, SecurityRule
from app.services import rules_store

# Comment prefixes that mark a line as documentation rather than live code.
COMMENT_PREFIXES = ("#", "//", "*", "<!--")


# Longest one search may run, and longest one file may take across all rules.
# Rules can be user-supplied, and even a sound rule can be slow on a minified
# line, so every search is bounded. `regex` supports timeouts; `re` does not.
SEARCH_TIMEOUT_SECONDS = 1.0
FILE_TIMEOUT_SECONDS = 30.0

# Detected languages that a rule written for another language also covers.
_LANGUAGE_PARENT = {
    "React JSX": "JavaScript",
    "React TSX": "TypeScript",
    "Bash": "Shell",
    "Jinja": "HTML",
    "Vue": "HTML",
    "Svelte": "HTML",
    "EJS": "HTML",
    "Handlebars": "HTML",
}


class FileScanStatus:
    """Which rules could not finish on the file being scanned."""

    def __init__(self) -> None:
        self.deadline = time.monotonic() + FILE_TIMEOUT_SECONDS
        self.unfinished_rules: list[str] = []


_file_status: ContextVar[FileScanStatus | None] = ContextVar("clarix_file_status", default=None)


@contextmanager
def track_file_scan() -> Iterator[FileScanStatus]:
    """Collect unfinished rules from every scan_rules call made in this block."""
    status = FileScanStatus()
    token = _file_status.set(status)
    try:
        yield status
    finally:
        _file_status.reset(token)


@lru_cache(maxsize=2048)
def _compile(pattern: str, multiline: bool) -> regex.Pattern:
    return regex.compile(pattern, regex.MULTILINE | regex.DOTALL if multiline else 0)


def _rule_applies(rule_language: str, file_language: str) -> bool:
    return rule_language in ("*", file_language, _LANGUAGE_PARENT.get(file_language))


def _build_issue(rule: SecurityRule, relative_path: str, line: int, code_snippet: str | None = None) -> Issue:
    return Issue(
        category=Category.SECURITY,
        severity=rule.severity,
        file=relative_path,
        line=line,
        description=rule.description,
        recommendation=rule.recommendation,
        compliance_ref=rule.compliance_ref,
        hipaa_reference=rule.compliance_ref if rule.scanner == "hipaa" else None,
        code_snippet=code_snippet,
        source=f"{rule.scanner}_scanner",
        rule_id=rule.id,
    )


def scan_rules(relative_path: str, language: str, content: str, *, scanner: str | None = None) -> list[Issue]:
    """Run every enabled rule on one file, or only those of one scanner such as "hipaa"."""
    issues: list[Issue] = []
    status = _file_status.get() or FileScanStatus()

    code_lines = [
        (number, line, stripped)
        for number, line in enumerate(content.splitlines(), 1)
        if (stripped := line.strip()) and not stripped.startswith(COMMENT_PREFIXES)
    ]

    for rule in rules_store.get_active_rules(scanner=scanner):
        if not _rule_applies(rule.language, language):
            continue
        if time.monotonic() > status.deadline:
            status.unfinished_rules.append(rule.id)
            continue

        # A pattern that names a line break is matched against the whole file.
        multiline = "\\n" in rule.pattern or "\n" in rule.pattern
        pattern = _compile(rule.pattern, multiline)
        try:
            if multiline:
                m = pattern.search(content, timeout=SEARCH_TIMEOUT_SECONDS)
                if m:
                    issues.append(_build_issue(rule, relative_path, content[: m.start()].count("\n") + 1))
                continue
            for number, line, stripped in code_lines:
                if pattern.search(line, timeout=SEARCH_TIMEOUT_SECONDS):
                    issues.append(_build_issue(rule, relative_path, number, code_snippet=stripped[:150]))
        except TimeoutError:
            # Matches found before the timeout are kept; the rule is reported
            # as unfinished so the file does not look fully checked.
            status.unfinished_rules.append(rule.id)
    return issues
