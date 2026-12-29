"""Main analysis orchestrator."""
import hashlib
import math
import re
import threading
from collections import Counter
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.models import (
    SEVERITY_ORDER,
    Category,
    CodeMap,
    DesignReview,
    FileAnalysis,
    Issue,
    LanguageBreakdown,
    ProjectReport,
    ScanCoverage,
    Severity,
    SuppressedFinding,
    UncheckedFile,
    WebRoute,
)
from app.services import ai_review, design_review, topic_review
from app.services.compare import similar_ai_finding
from app.services.coverage import apply_coverage_to_checklists, fingerprint, finish_coverage, rules_version
from app.services.external_scanners import Scanner, run_scanners
from app.services.file_utils import CODE_EXTENSIONS, Discovery, count_lines, estimate_tokens, read_file_content
from app.services.fp_store import find_mark, hash_description
from app.services.framework_prompts import get_framework_block
from app.services.frameworks import add_refs, build_checklist, to_scan
from app.services.llm import SYNTHESIS_FILE_LIMIT, AIReplyError, LLMClient, ReplyCutOff
from app.services.sarif import CLARIX_VERSION
from app.services.scanner_common import scan_rules, track_file_scan
from app.services.security import check_dependencies
from app.services.weaknesses import HOLDS_SECRET, SEVERITY_POLICY, merge_duplicates

# Stop AI review after this many failed calls in a row (bad key, provider down).
_MAX_CONSECUTIVE_AI_FAILURES = 5
_REQUEST_FAILED = "AI request failed"

# How often to cut a part of a file in half when the reply about it is too long.
_MAX_HALVINGS = 3


class ScanCancelled(Exception):
    """The person stopped the scan."""


def describe_ai_error(error: Exception) -> str:
    """Name the failure without its message, which can contain the API key."""
    if isinstance(error, AIReplyError):
        return str(error)
    if isinstance(error, ai_review.SpendingLimitReached):
        return "The spending limit was reached"
    status = getattr(error, "status_code", None)
    return f"{_REQUEST_FAILED} ({type(error).__name__}{f', HTTP {status}' if status else ''})"


def _line_number(value: Any) -> int | None:
    """The first line of what the AI gave as a place, such as 12, "12" or "12-14"."""
    found = re.match(r"\s*(\d+)", str(value))
    return int(found[1]) if found else None


def _usable(result) -> bool:
    return isinstance(result, dict) and not result.get("_failed") and isinstance(result.get("issues"), list)


# Where each severity starts on the 0 to 100 scale.
_RISK_BANDS = {Severity.CRITICAL: 75, Severity.HIGH: 50, Severity.MEDIUM: 25, Severity.LOW: 1}


def risk_score(issues: Iterable[Issue]) -> int:
    """The worst security finding sets the band, and the number like it sets the place within the band.

    So the score drops when the worst findings are fixed, however many there
    were, and the same findings always give the same score.
    """
    count = Counter(i.severity for i in issues if i.category == Category.SECURITY)
    for severity, start in _RISK_BANDS.items():
        if count[severity]:
            # 1 finding is at the start of the band, and about 1,000 reach the end.
            return start + min(23, round(8 * math.log10(count[severity])))
    return 0


def describe_structure(code_map: CodeMap, issues: Iterable[Issue]) -> str:
    """The code map in words, so that the AI's architecture review rests on the whole project."""
    lines = [f"{code_map.files} Python and JavaScript/TypeScript files, {code_map.lines} lines, "
             f"{code_map.links} imports between them.", "Folders and the folders they import from most:"]
    for folder in code_map.folders:
        uses = ", ".join(f"{name} ({n})" for name, n in list(folder.uses.items())[:6])
        lines.append(f"- {folder.name}: {folder.files} files, {folder.lines} lines; uses {uses or 'none'}")
    lines.append("Files that most others import: "
                 + (", ".join(f"{f.file} ({f.used_by})" for f in code_map.most_used) or "none"))
    lines += [f"- {i.file}: {i.description}" for i in issues if i.weakness in ("import-cycle", "large-file")][:15]
    return "\n".join(lines)


class CodeAnalyzer:
    def __init__(
        self,
        llm_client: LLMClient | None = None,
        max_file_tokens: int = 8000,
        cancel_event=None,
        frameworks: list[str] | None = None,
        cross_file_context: bool = False,
        cross_file_context_max_tokens: int = 2000,
        max_ai_files: int | None = None,
        max_ai_file_size_kb: int | None = None,
        ai_concurrency: int = 1,
        scanners: Sequence[Scanner] = (),
        scanner_options: dict[str, Any] | None = None,
        ai_scope: str = "app",  # or "all", to send tests, documentation and data files too
        project: str | Sequence[str] | None = None,  # whose false-positive marks apply, see projects.keys
        cross_file_review: bool = False,  # compare related code and look again at findings, see topic_review
        topic_tokens: int = 30_000,
        second_look_max: int = 50,
        old_findings_max: int | None = None,
        old_findings_max_cost: float | None = 2.0,
    ):
        self.cross_file_review = cross_file_review
        self.topic_tokens = topic_tokens
        self.second_look_max = second_look_max
        self.old_findings_max, self.old_findings_max_cost = old_findings_max, old_findings_max_cost
        self.ai_scope = ai_scope
        self.project = project
        self.llm = llm_client
        # What needs more than one file can have a stronger model of its own.
        self.deep_llm = getattr(llm_client, "deep", None) or llm_client
        self.max_file_tokens = max_file_tokens
        self.max_ai_files = max_ai_files
        self.max_ai_file_size_kb = max_ai_file_size_kb
        self.ai_concurrency = ai_concurrency
        self.scanners = scanners
        self.scanner_options = scanner_options or {}
        self.cancel_event = cancel_event
        # Validated once at construction time so a bad id fails fast
        # (instead of crashing mid-analysis inside the LLM call).
        if frameworks:
            get_framework_block(frameworks)  # raises ValueError on unknown id
        self.frameworks = frameworks or []
        self.cross_file_context = cross_file_context
        self.cross_file_context_max_tokens = cross_file_context_max_tokens

    def _check_cancel(self):
        if self.cancel_event and self.cancel_event.is_set():
            raise ScanCancelled

    def _filter_false_positives(self, issues: list[Issue], coverage: ScanCoverage) -> list[Issue]:
        """Drop issues that match an FP mark in the store.

        Static-scanner issues (rule_id set) match on (file_path, rule_id) and,
        when the mark is for one line, on that line's text.
        LLM-detected issues (rule_id None) match on (file_path,
        description_hash). The store is consulted once per call.
        """
        if not issues:
            return issues
        kept: list[Issue] = []
        for issue in issues:
            if issue.rule_id is not None:
                mark = find_mark(issue.file, rule_id=issue.rule_id, project=self.project, line_hash=issue.line_hash,
                                 merged_rules=issue.also_found_by)
            else:
                mark = find_mark(issue.file, description_hash=hash_description(issue.description), project=self.project)
            if not mark:
                kept.append(issue)
                continue
            coverage.findings_suppressed += 1
            coverage.suppressed.append(SuppressedFinding(
                issue=issue, reason=mark.get("reason") or "", marked_by=mark.get("marked_by") or "",
                marked_at=mark.get("marked_at") or "",
            ))
        return kept

    def analyze_repo(
        self,
        repo_path: str,
        files: list[tuple[Path, str, int]],
        repo_name: str,
        source_type: str,
        on_progress=None,
        mode: str = "per_file",
        # backward compat — callers that still pass static_only=True are handled in analysis.py
        static_only: bool = False,
        discovery: Discovery | None = None,
        earlier_files: Iterable[str] = (),  # had findings in an earlier scan
        old_findings: Iterable[topic_review.OldFinding] = (),  # that the AI reported before and that are still open
    ) -> ProjectReport:
        if static_only or self.llm is None:
            mode = "static"

        repo_path_obj = Path(repo_path)
        all_issues: list[Issue] = []
        language_stats: dict = {}
        total = len(files)

        coverage = ScanCoverage()
        external: dict[str, list[Issue]] = {}
        given_to_scanners: set[str] = set()
        code_map: CodeMap | None = None
        uses: dict[str, list[str]] = {}
        routes: list[WebRoute] = []
        design: DesignReview | None = None
        ai_libraries: list[str] = []
        if self.scanners:
            results = run_scanners(
                repo_path, self.scanners, cancel=self.cancel_event, on_progress=on_progress, **self.scanner_options,
            )
            coverage.scanners, given_to_scanners, code_map = results.runs, results.files, results.code_map
            uses, routes, design = results.uses, results.routes, results.design_review
            ai_libraries = results.ai_libraries
            self._check_cancel()
            for issue in results.issues:
                external.setdefault(issue.file, []).append(issue)
        if not any(s.id == "osv-scanner" and s.status == "completed" for s in coverage.scanners):
            all_issues.extend(check_dependencies(repo_path))

        file_analyses = self._scan_files(
            repo_path_obj, files, language_stats, all_issues, coverage, on_progress, total, external
        )
        # What is left is in files that the static rules do not read, such as lock files.
        repo_issues = self._filter_false_positives(
            merge_duplicates(i for found in external.values() for i in found), coverage)
        all_issues.extend(repo_issues)
        scanned = given_to_scanners | {Path(fa.file_path).as_posix() for fa in file_analyses if fa.analyzed}
        for path in earlier_files:
            if path in scanned:
                coverage.earlier_files[path] = "present"
            elif Path(path).is_absolute() or ".." in Path(path).parts:
                continue
            else:
                exists = (repo_path_obj / path).exists()
                coverage.earlier_files[path] = "left_out" if exists else "gone"

        synthesis: dict = {}
        if mode != "static":
            coverage.ai.requested = True
            candidates = self._select_for_ai(file_analyses, coverage, whole_files=mode == "bundle")
            if mode == "bundle":
                synthesis = self._review_bundle(repo_path_obj, candidates, file_analyses, all_issues, coverage, on_progress)
            else:
                code = self._code(repo_path_obj, file_analyses, uses, routes)
                self._review_per_file(repo_path_obj, candidates, all_issues, coverage, on_progress, code)
                reviewer, design = self._review_across_files(
                    repo_path_obj, code, file_analyses, all_issues, coverage, on_progress, old_findings, code_map, design)
                synthesis = self._synthesize(file_analyses, all_issues, coverage, on_progress, len(candidates), code_map, design)
                if reviewer:
                    items = synthesis.get("project_level_issues")
                    topic_review.match_project_findings(reviewer, old_findings, items if isinstance(items, list) else [])
                    self._check_cancel()

        languages = [
            LanguageBreakdown(language=lang, file_count=s["count"], line_count=s["lines"])
            for lang, s in language_stats.items()
        ]
        languages.sort(key=lambda x: x.file_count, reverse=True)

        if self.llm and mode != "static":
            usage = getattr(self.llm, "usage", None)
            if usage:
                coverage.ai.requests, coverage.ai.cost_usd = usage.requests, usage.cost_usd
                coverage.ai.input_tokens, coverage.ai.output_tokens = usage.input_tokens, usage.output_tokens
                coverage.ai.models = [m for m in usage.models if m.requests]
        # Tests and documentation often hold insecure code on purpose.
        app_issues = [i for i in all_issues if i.area == "app"]
        score = risk_score(app_issues)
        frameworks = to_scan(self.frameworks, bool(ai_libraries))
        add_refs([*all_issues, *(s.issue for s in coverage.suppressed)], frameworks)
        checklists = [build_checklist(framework, app_issues) for framework in frameworks]
        finish_coverage(coverage, file_analyses, discovery)
        apply_coverage_to_checklists(coverage, checklists, bool(ai_libraries))

        proj_issues = list(repo_issues)
        for pi in synthesis.get("project_level_issues") or []:
            try:
                proj_issues.append(Issue(
                    category=Category(pi.get("category", "deployment")),
                    severity=Severity(pi.get("severity", "medium")),
                    file=pi.get("file", "project-wide"),
                    line=pi.get("line"),
                    description=pi.get("description", ""),
                    recommendation=pi.get("recommendation", ""),
                    source="llm"
                ))
            except (ValueError, KeyError, AttributeError):
                coverage.ai.findings_dropped += 1
                continue

        assessment = synthesis.get("overall_assessment") or ""
        if not assessment:
            n = len(app_issues)
            c = len([i for i in app_issues if i.severity == Severity.CRITICAL])
            h = len([i for i in app_issues if i.severity == Severity.HIGH])
            sev_parts = []
            if c:
                sev_parts.append(f"{c} critical")
            if h:
                sev_parts.append(f"{h} high severity")
            label = "Static analysis" if mode == "static" else "Analysis"
            assessment = f"{label} found {n} issue{'s' if n != 1 else ''} in the application"
            if sev_parts:
                assessment += f", including {' and '.join(sev_parts)}"
            if elsewhere := len(all_issues) - n:
                assessment += f". Another {elsewhere} are in tests and documentation, and do not count toward the score"
            if mode == "static":
                assessment += ". No LLM-based code review was performed; results come from static rules and scanners only."

        return ProjectReport(
            repo_name=repo_name,
            source_type=source_type,
            languages=languages,
            overall_risk_score=score,
            overall_assessment=assessment,
            file_analyses=file_analyses,
            project_level_issues=proj_issues,
            security_findings=[i for i in all_issues if i.category == Category.SECURITY],
            checklists=checklists,
            ai_libraries=ai_libraries,
            coverage=coverage,
            code_map=code_map,
            design_review=design,
            routes=routes,
            metadata={
                "total_files_analyzed": len([f for f in file_analyses if f.analyzed]),
                "total_files_skipped": len([f for f in file_analyses if not f.analyzed]),
                "total_issues_found": len(all_issues),
                "llm_provider": self.llm.provider if self.llm else "none",
                "llm_model": self.llm.model if self.llm else "static-only",
                "llm_deep_model": self.deep_llm.model if self.deep_llm and self.llm and mode == "per_file"
                and self.deep_llm.model != self.llm.model else None,
                "llm_file_effort": getattr(self.llm, "effort", None),
                "analysis_mode": mode,
                "ai_prompt": ai_review.PROMPT_VERSION if mode == "per_file" else None,
                "frameworks": self.frameworks,
                "clarix_version": CLARIX_VERSION,
                "framework_editions": {framework.key: framework.name for framework in frameworks},
                "rules_version": rules_version(),
                "severity_policy": SEVERITY_POLICY,
                "file_types": sorted(CODE_EXTENSIONS),
                # Identifies the exact code that was scanned, also without a commit.
                "source_sha256": hashlib.sha256("".join(
                    f"{fa.sha256}  {Path(fa.file_path).as_posix()}\n" for fa in file_analyses
                ).encode()).hexdigest(),
            },
            generated_at=datetime.now(UTC).isoformat()
        )

    # ------------------------------------------------------------------
    # Static rules: every file, whatever the AI limits are
    # ------------------------------------------------------------------

    def _scan_files(self, repo_path_obj, files, language_stats, all_issues, coverage, on_progress, total, external):
        file_analyses = []
        for i, (rel_path, language, size) in enumerate(files):
            self._check_cancel()
            if on_progress:
                on_progress(f"Static scan: {rel_path}", i + 1, total)

            abs_path = repo_path_obj / rel_path
            path = str(rel_path)
            stats = language_stats.setdefault(language, {"count": 0, "lines": 0})
            stats["count"] += 1

            content = read_file_content(abs_path)
            if content is None:
                file_analyses.append(FileAnalysis(
                    file_path=path, language=language, size_bytes=size,
                    analyzed=False, skip_reason="File could not be read",
                ))
                continue

            stats["lines"] += count_lines(content)
            with track_file_scan() as status:
                found = scan_rules(path, language, content)
            if status.unfinished_rules:
                n = len(set(status.unfinished_rules))
                coverage.files_partly_scanned.append(UncheckedFile(
                    path=path, reason=f"{n} rule{'s' if n != 1 else ''} timed out",
                ))
            issues = merge_duplicates(found + external.pop(rel_path.as_posix(), []))
            lines = content.splitlines()
            secrets = {i.line for i in issues if i.weakness in HOLDS_SECRET}
            for issue in issues:
                if not issue.line or issue.line > len(lines):
                    continue
                if issue.line in secrets:
                    # Reports get shared, and a secret could also be guessed from a fingerprint.
                    issue.code_snippet = None
                    continue
                text = " ".join(lines[issue.line - 1].split())
                issue.line_hash = fingerprint(text)
                issue.code_snippet = issue.code_snippet or text[:300] or None
            issues = self._filter_false_positives(issues, coverage)
            all_issues.extend(issues)
            file_analyses.append(FileAnalysis(
                file_path=path, language=language, size_bytes=size,
                sha256=hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest(),
                issues=issues, token_count=estimate_tokens(content),
            ))
        return file_analyses

    # ------------------------------------------------------------------
    # AI review
    # ------------------------------------------------------------------

    @staticmethod
    def _skip_ai(fa: FileAnalysis, reason: str) -> None:
        fa.ai_status = "not_reviewed"
        fa.skip_reason = f"No AI review: {reason}"

    def _select_for_ai(self, file_analyses: list[FileAnalysis], coverage: ScanCoverage, whole_files: bool) -> list[FileAnalysis]:
        """Pick the files to send. In a bundle, a file has to fit as a whole."""
        for fa in file_analyses:
            if not fa.analyzed:
                fa.ai_status = "not_reviewed"
        chosen = ai_review.wanted(file_analyses, self.ai_scope == "all")
        coverage.ai.files_wanted = len(chosen)
        if self.ai_scope != "all":
            coverage.ai.left_out = ai_review.count_left_out(fa for fa in file_analyses if fa.analyzed)
        candidates = []
        for fa in chosen:
            if whole_files and fa.token_count > self.max_file_tokens:
                self._skip_ai(fa, f"file too large for a bundle ({fa.token_count:,} estimated tokens > {self.max_file_tokens:,} limit)")
            elif self.max_ai_file_size_kb and fa.size_bytes > self.max_ai_file_size_kb * 1024:
                self._skip_ai(fa, f"file too large (over {self.max_ai_file_size_kb} KB)")
            else:
                candidates.append(fa)
        if self.max_ai_files is not None:
            for fa in candidates[self.max_ai_files:]:
                self._skip_ai(fa, f"over the {self.max_ai_files}-file AI limit")
            candidates = candidates[:self.max_ai_files]
        return candidates

    def _build_llm_issue(self, issue_data, path: str, coverage: ScanCoverage) -> Issue | None:
        try:
            return Issue(
                category=Category(issue_data.get("category", "bug")),
                severity=Severity(issue_data.get("severity", "medium")),
                file=path,
                line=_line_number(issue_data.get("line")),
                description=issue_data.get("description", ""),
                recommendation=issue_data.get("recommendation", ""),
                source="llm"
            )
        except (ValueError, KeyError, AttributeError):
            coverage.ai.findings_dropped += 1
            return None

    def _add_llm_issues(self, fa: FileAnalysis, issues: list[Issue], all_issues, coverage) -> int:
        kept = self._filter_false_positives(issues, coverage)
        fa.issues = fa.issues + kept
        fa.ai_status = "reviewed"
        all_issues.extend(kept)
        return len(kept)

    def _code(self, repo_path_obj, file_analyses, uses, routes) -> topic_review.Code:
        """The files that the AI may read, whatever the limit on the number of files to review one by one."""
        texts = {}
        if self.cross_file_context or self.cross_file_review:
            for fa in ai_review.wanted(file_analyses, self.ai_scope == "all"):
                if self.max_ai_file_size_kb and fa.size_bytes > self.max_ai_file_size_kb * 1024:
                    continue
                if (content := read_file_content(repo_path_obj / fa.file_path)) is not None:
                    texts[Path(fa.file_path).as_posix()] = content
        return topic_review.Code(texts, uses, routes)

    def _review_across_files(self, repo_path_obj, code, file_analyses, all_issues, coverage, on_progress, old_findings, code_map, design,
                             ) -> tuple[topic_review.Reviewer | None, DesignReview | None]:
        """What needs more than one file. See `topic_review`. The files that were reviewed stay those of the review before."""
        if not self.cross_file_review or not any(fa.ai_status == "reviewed" for fa in file_analyses):
            return None, design
        assert self.llm is not None and self.deep_llm is not None

        def reviewer_with(llm: LLMClient) -> topic_review.Reviewer:
            return topic_review.Reviewer(
                llm, code, coverage.ai, concurrency=self.ai_concurrency, on_progress=on_progress, describe_error=describe_ai_error,
                cancelled=lambda: bool(self.cancel_event and self.cancel_event.is_set()))
        reviewer = reviewer_with(self.deep_llm)
        by_path = {Path(fa.file_path).as_posix(): fa for fa in file_analyses}

        def add(issues: Iterable[Issue]) -> None:
            for issue in issues:
                fa = by_path[issue.file]
                issue.file = fa.file_path
                known = next((i for i in fa.issues if i.source == "llm" and i.line and issue.line and abs(i.line - issue.line) <= 3
                              and i.category == issue.category and similar_ai_finding(i, issue)), None)
                if known:
                    known.other_places = known.other_places or issue.other_places
                    continue
                kept = self._filter_false_positives([issue], coverage)
                fa.issues = fa.issues + kept
                all_issues.extend(kept)

        add(topic_review.compare_topics(reviewer, self.topic_tokens, get_framework_block(self.frameworks)))
        self._check_cancel()
        structure = describe_structure(code_map, all_issues) if code_map else ""
        docs = design_review.documents(file_analyses, lambda path: read_file_content(repo_path_obj / path))
        found, design = design_review.review_design(
            reviewer, file_analyses, all_issues, structure, docs, self.topic_tokens, design, code_map)
        add(found)
        self._check_cancel()
        # This reads single files, so it is work for the model that does that.
        add(topic_review.check_old_findings(
            reviewer_with(self.llm), old_findings, all_issues, {path: fa.sha256 for path, fa in by_path.items()}, self.old_findings_max,
            self.old_findings_max_cost, everything=self.ai_scope == "all"))
        self._check_cancel()
        topic_review.second_look(reviewer, all_issues, self.second_look_max)
        self._check_cancel()
        return reviewer, design

    def _ask_ai(self, repo_path_obj, fa: FileAnalysis, code: topic_review.Code) -> tuple[str, dict, str]:
        """Send one file, in parts if it is long. Returns its AI status, what was found, and what went wrong.

        A file counts as reviewed only when every part was. What was found in
        the other parts is kept all the same.
        """
        assert self.llm is not None
        abs_path = repo_path_obj / fa.file_path
        content = read_file_content(abs_path)
        if content is None:
            return "not_reviewed", {}, "file could not be read"
        if not content.strip():
            return "reviewed", ai_review.merge([]), ""
        context = ""
        if self.cross_file_context:
            from app.services.context import build_context_for_file
            context = build_context_for_file(
                repo_path_obj, abs_path, fa.language, content, max_tokens=self.cross_file_context_max_tokens,
            ) + topic_review.context_for(code, Path(fa.file_path).as_posix())
        of_lines = count_lines(content)
        waiting = [(*part, 0) for part in ai_review.split(content, self.max_file_tokens)]
        replies: list[dict] = []
        status, problems = "reviewed", []
        while waiting:
            first_line, text, halvings = waiting.pop(0)
            if self.cancel_event and self.cancel_event.is_set():
                return "not_reviewed", {}, "cancelled"
            try:
                reply = self._ask_about(fa, text, context, first_line, of_lines)
                if _usable(reply):
                    replies.append(reply)
                    continue
                problem = "AI reply was unreadable"
            except ai_review.SpendingLimitReached:
                status = "not_reviewed"
                problems.append("the spending limit was reached")
                break
            except ReplyCutOff as e:
                parts = ai_review.halves(first_line, text) if halvings < _MAX_HALVINGS else []
                if parts:
                    waiting = [(*part, halvings + 1) for part in parts] + waiting
                    continue
                problem = str(e)
            except Exception as e:
                problem = describe_ai_error(e)
                if not isinstance(e, AIReplyError):
                    status = "failed"
                    problems.append(problem)
                    break  # the service has a problem, so the other parts would fail too
            status = "failed"
            last = first_line + count_lines(text) - 1
            problems.append(problem if last - first_line + 1 >= of_lines else f"{problem} (lines {first_line} to {last})")
        return status, ai_review.merge(replies), "; ".join(problems[:3])

    def _ask_about(self, fa: FileAnalysis, text: str, context: str, first_line: int, of_lines: int) -> dict:
        assert self.llm is not None
        for _ in range(2):  # an unreadable reply is rare, and a second one more so
            reply = self.llm.analyze_file(
                fa.file_path, fa.language, text, frameworks=self.frameworks, context=context,
                first_line=first_line, of_lines=of_lines,
            )
            if _usable(reply):
                break
        return reply

    def _review_per_file(self, repo_path_obj, candidates, all_issues, coverage, on_progress, code) -> None:
        """One AI call per file, several at a time. A failed call is recorded and the scan goes on."""
        lock = threading.Lock()
        failures_in_a_row = 0

        def review(fa: FileAnalysis) -> tuple[str, dict, str]:
            nonlocal failures_in_a_row
            if self.cancel_event and self.cancel_event.is_set():
                return "not_reviewed", {}, "cancelled"
            with lock:
                if failures_in_a_row >= _MAX_CONSECUTIVE_AI_FAILURES:
                    return "not_reviewed", {}, "stopped after repeated AI errors"
            status, found, problem = self._ask_ai(repo_path_obj, fa, code)
            with lock:
                # An answer that cannot be used says nothing about the next file.
                if problem.startswith(_REQUEST_FAILED):
                    failures_in_a_row += 1
                elif failures_in_a_row < _MAX_CONSECUTIVE_AI_FAILURES:
                    failures_in_a_row = 0
            return status, found, problem

        total = len(candidates)
        if on_progress:
            on_progress("AI review", 0, total)
        with ThreadPoolExecutor(max_workers=self.ai_concurrency) as pool:
            futures = {pool.submit(review, fa): fa for fa in candidates}
            for done, future in enumerate(as_completed(futures), 1):
                if on_progress:
                    on_progress(f"AI review: {futures[future].file_path}", done, total)
        self._check_cancel()

        # In the order sent, so that the same replies always give the same report.
        for future, fa in futures.items():
            status, reply, problem = future.result()
            if reply:
                built = [self._build_llm_issue(d, fa.file_path, coverage) for d in reply["issues"]]
                self._add_llm_issues(fa, [x for x in built if x], all_issues, coverage)
                fa.summary = reply["summary"]
            if status == "not_reviewed":
                self._skip_ai(fa, problem)
            elif status == "failed":
                fa.ai_status, fa.skip_reason = "failed", problem

    def _synthesize(self, file_analyses, all_issues, coverage, on_progress, total, code_map, design=None) -> dict:
        assert self.deep_llm is not None
        reviewed = [fa for fa in file_analyses if fa.ai_status == "reviewed"]
        if not reviewed:
            return {}
        self._check_cancel()
        if on_progress:
            on_progress("Synthesizing project analysis...", total, total)
        reviewed.sort(key=lambda fa: not fa.issues)
        file_summaries = [
            {
                "file_path": fa.file_path,
                "language": fa.language,
                "summary": fa.summary,
                "issues": [
                    {"severity": i.severity.value, "category": i.category.value, "description": i.description}
                    for i in fa.issues
                ]
            }
            for fa in reviewed
        ]
        representative = sorted(
            [i for i in all_issues if i.area == "app" and i.severity in (Severity.CRITICAL, Severity.HIGH)],
            key=lambda x: (-SEVERITY_ORDER.index(x.severity.value), x.category.value)
        )[:25]
        try:
            known = describe_structure(code_map, all_issues) if code_map else ""
            if design and design.verdict:
                titles = "".join(f"\n- {i.design.title}" for i in all_issues if i.design and i.area == "app")
                known += (f"\n\nThe design was reviewed separately, so do not report problems with the structure again. The verdict: "
                          f"{design.verdict}\nFindings:{titles or ' none'}")
            structure = {"structure": known} if known else {}
            result = self.deep_llm.synthesize_project(
                file_summaries, representative, frameworks=self.frameworks, **structure,
            )
            problem = "AI reply was unreadable"
        except Exception as e:
            result, problem = None, describe_ai_error(e)
        if not isinstance(result, dict) or result.get("_failed"):
            coverage.ai.architecture_status, coverage.ai.architecture_error = "failed", problem
            return {}
        coverage.ai.architecture_status = "completed"
        coverage.ai.architecture_files = min(len(file_summaries), SYNTHESIS_FILE_LIMIT)
        return result

    def _review_bundle(self, repo_path_obj, candidates, file_analyses, all_issues, coverage, on_progress):
        """One AI call for as many files as fit in the token budget."""
        assert self.llm is not None
        sent: dict[str, FileAnalysis] = {}
        bundle_files = []
        budget = ai_review.BUNDLE_TOKENS
        for fa in sorted(candidates, key=lambda fa: (not fa.issues, fa.token_count)):
            if fa.token_count > budget:
                self._skip_ai(fa, "did not fit in the AI bundle")
                continue
            content = read_file_content(repo_path_obj / fa.file_path)
            if content is None:
                self._skip_ai(fa, "file could not be read")
                continue
            sent[fa.file_path] = fa
            bundle_files.append({"path": fa.file_path, "language": fa.language, "content": content})
            budget -= fa.token_count
        if not bundle_files:
            return {}

        self._check_cancel()
        if on_progress:
            on_progress(f"Sending {len(bundle_files)} files to AI for review...", len(bundle_files), len(bundle_files))
        try:
            result = self.llm.analyze_bundle(bundle_files, frameworks=self.frameworks)
            error = None if _usable(result) else "AI reply was unreadable"
        except Exception as e:
            error = describe_ai_error(e)
        if error:
            coverage.ai.architecture_status, coverage.ai.architecture_error = "failed", error
            for fa in sent.values():
                fa.ai_status, fa.skip_reason = "failed", error
            return {}

        by_file: dict[str, list[Issue]] = {path: [] for path in sent}
        for issue_data in result["issues"]:
            path = issue_data.get("file") if isinstance(issue_data, dict) else None
            if path not in by_file:
                coverage.ai.findings_dropped += 1
                continue
            issue = self._build_llm_issue(issue_data, path, coverage)
            if issue:
                by_file[path].append(issue)
        for path, fa in sent.items():
            n = self._add_llm_issues(fa, by_file[path], all_issues, coverage)
            fa.summary = f"{n} AI-detected issue{'s' if n != 1 else ''}." if n else "No AI-detected issues."
        coverage.ai.architecture_status = "completed"
        coverage.ai.architecture_files = len(sent)
        return result
