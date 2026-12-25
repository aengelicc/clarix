"""Main analysis orchestrator."""
import hashlib
import threading
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.models import (
    Category,
    FileAnalysis,
    Issue,
    LanguageBreakdown,
    ProjectReport,
    ScanCoverage,
    Severity,
    SuppressedFinding,
    UncheckedFile,
)
from app.services.cis_controls import build_cis_checklist, scan_cis
from app.services.coverage import apply_coverage_to_checklists, fingerprint, finish_coverage
from app.services.external_scanners import Scanner, run_scanners
from app.services.file_utils import Discovery, count_lines, estimate_tokens, read_file_content
from app.services.gdpr import build_gdpr_checklist, scan_gdpr
from app.services.hipaa import build_hipaa_checklist, scan_hipaa
from app.services.llm import SYNTHESIS_FILE_LIMIT, LLMClient
from app.services.owasp_top10 import build_owasp_checklist, scan_owasp
from app.services.pci_dss import build_pci_checklist, scan_pci
from app.services.scanner_common import track_file_scan
from app.services.security import check_dependencies, scan_file
from app.services.soc2 import build_soc2_checklist, scan_soc2
from app.services.weaknesses import merge_duplicates

# Leave ~15k for system prompt and 16k for output; rest is code content
_BUNDLE_TOKEN_BUDGET = 150_000

# Stop AI review after this many failed calls in a row (bad key, provider down).
_MAX_CONSECUTIVE_AI_FAILURES = 5


class ScanCancelled(Exception):
    """The person stopped the scan."""


def describe_ai_error(error: Exception) -> str:
    """Name the failure without its message, which can contain the API key."""
    status = getattr(error, "status_code", None)
    return f"AI request failed ({type(error).__name__}{f', HTTP {status}' if status else ''})"


def _usable(result) -> bool:
    return isinstance(result, dict) and not result.get("_failed") and isinstance(result.get("issues"), list)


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
    ):
        self.llm = llm_client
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
            from app.services.framework_prompts import get_framework_block
            get_framework_block(frameworks)  # raises ValueError on unknown id
        self.frameworks = frameworks or []
        self.cross_file_context = cross_file_context
        self.cross_file_context_max_tokens = cross_file_context_max_tokens

    def _check_cancel(self):
        if self.cancel_event and self.cancel_event.is_set():
            raise ScanCancelled

    def _run_static_scanners(self, abs_path, rel_path_str: str, language: str, content: str) -> list[Issue]:
        return (
            scan_file(abs_path, rel_path_str, language, content)
            + scan_hipaa(abs_path, rel_path_str, language, content)
            + scan_pci(abs_path, rel_path_str, language, content)
            + scan_gdpr(abs_path, rel_path_str, language, content)
            + scan_soc2(abs_path, rel_path_str, language, content)
            + scan_owasp(abs_path, rel_path_str, language, content)
            + scan_cis(abs_path, rel_path_str, language, content)
        )

    def _merge_and_filter(self, found: list[Issue], coverage: ScanCoverage) -> list[Issue]:
        return self._filter_false_positives(merge_duplicates(found), coverage)

    def _filter_false_positives(self, issues: list[Issue], coverage: ScanCoverage) -> list[Issue]:
        """Drop issues that match an FP mark in the store.

        Static-scanner issues (rule_id set) match on (file_path, rule_id).
        LLM-detected issues (rule_id None) match on (file_path,
        description_hash). The store is consulted once per call.
        """
        if not issues:
            return issues
        from app.services import fp_store
        from app.services.fp_store import hash_description

        kept: list[Issue] = []
        for issue in issues:
            if issue.rule_id is not None:
                marks = [fp_store.find_mark(issue.file, rule_id=r) for r in [issue.rule_id, *issue.also_found_by]]
            else:
                marks = [fp_store.find_mark(issue.file, description_hash=hash_description(issue.description))]
            mark = next((m for m in marks if m), None)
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
        if self.scanners:
            coverage.scanners, found, given_to_scanners = run_scanners(
                repo_path, self.scanners, cancel=self.cancel_event, on_progress=on_progress, **self.scanner_options,
            )
            self._check_cancel()
            for issue in found:
                external.setdefault(issue.file, []).append(issue)
        if not any(s.id == "osv-scanner" and s.status == "completed" for s in coverage.scanners):
            all_issues.extend(check_dependencies(repo_path))

        file_analyses = self._scan_files(
            repo_path_obj, files, language_stats, all_issues, coverage, on_progress, total, external
        )
        # What is left is in files that the static rules do not read, such as lock files.
        repo_issues = self._merge_and_filter([i for found in external.values() for i in found], coverage)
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
            candidates = self._select_for_ai(file_analyses)
            review = self._review_bundle if mode == "bundle" else self._review_per_file
            synthesis = review(repo_path_obj, candidates, file_analyses, all_issues, coverage, on_progress)

        languages = [
            LanguageBreakdown(language=lang, file_count=s["count"], line_count=s["lines"])
            for lang, s in language_stats.items()
        ]
        languages.sort(key=lambda x: x.file_count, reverse=True)

        risk_score = self._calculate_risk_score(all_issues, synthesis.get("overall_risk_score"))
        hipaa_checklist = build_hipaa_checklist(all_issues)
        pci_checklist = build_pci_checklist(all_issues)
        gdpr_checklist = build_gdpr_checklist(all_issues)
        soc2_checklist = build_soc2_checklist(all_issues)
        owasp_checklist = build_owasp_checklist(all_issues)
        cis_checklist = build_cis_checklist(all_issues)
        finish_coverage(coverage, file_analyses, discovery)
        apply_coverage_to_checklists(coverage, {
            "hipaa": hipaa_checklist, "pci": pci_checklist, "gdpr": gdpr_checklist,
            "soc2": soc2_checklist, "owasp": owasp_checklist, "cis": cis_checklist,
        })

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
            n = len(all_issues)
            c = len([i for i in all_issues if i.severity == Severity.CRITICAL])
            h = len([i for i in all_issues if i.severity == Severity.HIGH])
            sev_parts = []
            if c:
                sev_parts.append(f"{c} critical")
            if h:
                sev_parts.append(f"{h} high severity")
            label = "Static analysis" if mode == "static" else "Analysis"
            assessment = f"{label} found {n} issue{'s' if n != 1 else ''}"
            if sev_parts:
                assessment += f", including {' and '.join(sev_parts)}"
            if mode == "static":
                assessment += ". No LLM-based code review was performed; results come from static rules and scanners only."

        return ProjectReport(
            repo_name=repo_name,
            source_type=source_type,
            languages=languages,
            overall_risk_score=risk_score,
            overall_assessment=assessment,
            file_analyses=file_analyses,
            project_level_issues=proj_issues,
            security_findings=[i for i in all_issues if i.category == Category.SECURITY],
            hipaa_checklist=hipaa_checklist,
            pci_checklist=pci_checklist,
            gdpr_checklist=gdpr_checklist,
            soc2_checklist=soc2_checklist,
            owasp_checklist=owasp_checklist,
            cis_checklist=cis_checklist,
            coverage=coverage,
            metadata={
                "total_files_analyzed": len([f for f in file_analyses if f.analyzed]),
                "total_files_skipped": len([f for f in file_analyses if not f.analyzed]),
                "total_issues_found": len(all_issues),
                "llm_provider": self.llm.provider if self.llm else "none",
                "llm_model": self.llm.model if self.llm else "static-only",
                "analysis_mode": mode,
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
                found = self._run_static_scanners(abs_path, path, language, content)
            if status.unfinished_rules:
                n = len(set(status.unfinished_rules))
                coverage.files_partly_scanned.append(UncheckedFile(
                    path=path, reason=f"{n} rule{'s' if n != 1 else ''} timed out",
                ))
            issues = self._merge_and_filter(found + external.pop(rel_path.as_posix(), []), coverage)
            lines = content.splitlines()
            secrets = {i.line for i in issues if i.weakness == "secret"}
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

    def _select_for_ai(self, file_analyses: list[FileAnalysis]) -> list[FileAnalysis]:
        """Pick the files to send, those with static findings first."""
        candidates = []
        for fa in file_analyses:
            if not fa.analyzed:
                fa.ai_status = "not_reviewed"
            elif fa.token_count > self.max_file_tokens:
                self._skip_ai(fa, f"file too large ({fa.token_count} estimated tokens > {self.max_file_tokens} limit)")
            elif self.max_ai_file_size_kb and fa.size_bytes > self.max_ai_file_size_kb * 1024:
                self._skip_ai(fa, f"file too large (over {self.max_ai_file_size_kb} KB)")
            else:
                candidates.append(fa)
        candidates.sort(key=lambda fa: not fa.issues)
        if self.max_ai_files is not None:
            for fa in candidates[self.max_ai_files:]:
                self._skip_ai(fa, f"over the {self.max_ai_files}-file AI limit")
            candidates = candidates[: self.max_ai_files]
        return candidates

    def _build_llm_issue(self, issue_data, path: str, coverage: ScanCoverage) -> Issue | None:
        try:
            return Issue(
                category=Category(issue_data.get("category", "bug")),
                severity=Severity(issue_data.get("severity", "medium")),
                file=path,
                line=issue_data.get("line"),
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

    def _ask_ai(self, repo_path_obj, fa: FileAnalysis) -> tuple[str, Any]:
        """Send one file. Returns the file's AI status, and the reply or the reason there is none."""
        assert self.llm is not None
        abs_path = repo_path_obj / fa.file_path
        content = read_file_content(abs_path)
        if content is None:
            return "not_reviewed", "file could not be read"
        try:
            context = ""
            if self.cross_file_context:
                from app.services.context import build_context_for_file
                context = build_context_for_file(
                    repo_path_obj, abs_path, fa.language, content,
                    max_tokens=self.cross_file_context_max_tokens,
                )
            result = self.llm.analyze_file(
                fa.file_path, fa.language, content, frameworks=self.frameworks, context=context,
            )
        except Exception as e:
            return "failed", describe_ai_error(e)
        return ("reviewed", result) if _usable(result) else ("failed", "AI reply was cut off or unreadable")

    def _review_per_file(self, repo_path_obj, candidates, file_analyses, all_issues, coverage, on_progress):
        """One AI call per file, several at a time. A failed call is recorded and the scan goes on."""
        lock = threading.Lock()
        failures_in_a_row = 0

        def review(fa: FileAnalysis) -> tuple[str, Any]:
            nonlocal failures_in_a_row
            if self.cancel_event and self.cancel_event.is_set():
                return "not_reviewed", "cancelled"
            with lock:
                if failures_in_a_row >= _MAX_CONSECUTIVE_AI_FAILURES:
                    return "not_reviewed", "stopped after repeated AI errors"
            status, detail = self._ask_ai(repo_path_obj, fa)
            with lock:
                if status == "failed":
                    failures_in_a_row += 1
                elif status == "reviewed" and failures_in_a_row < _MAX_CONSECUTIVE_AI_FAILURES:
                    failures_in_a_row = 0
            return status, detail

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
            status, detail = future.result()
            if status == "not_reviewed":
                self._skip_ai(fa, detail)
            elif status == "failed":
                fa.ai_status, fa.skip_reason = "failed", detail
            else:
                built = [self._build_llm_issue(d, fa.file_path, coverage) for d in detail["issues"]]
                self._add_llm_issues(fa, [x for x in built if x], all_issues, coverage)
                fa.summary = str(detail.get("summary") or "")

        return self._synthesize(file_analyses, all_issues, coverage, on_progress, total)

    def _synthesize(self, file_analyses, all_issues, coverage, on_progress, total) -> dict:
        assert self.llm is not None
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
            [i for i in all_issues if i.severity in (Severity.CRITICAL, Severity.HIGH)],
            key=lambda x: (x.severity.value, x.category.value)
        )[:25]
        try:
            result = self.llm.synthesize_project(file_summaries, representative, frameworks=self.frameworks)
        except Exception:
            result = None
        if not isinstance(result, dict) or result.get("_failed"):
            coverage.ai.architecture_status = "failed"
            return {}
        coverage.ai.architecture_status = "completed"
        coverage.ai.architecture_files = min(len(file_summaries), SYNTHESIS_FILE_LIMIT)
        return result

    def _review_bundle(self, repo_path_obj, candidates, file_analyses, all_issues, coverage, on_progress):
        """One AI call for as many files as fit in the token budget."""
        assert self.llm is not None
        sent: dict[str, FileAnalysis] = {}
        bundle_files = []
        budget = _BUNDLE_TOKEN_BUDGET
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
            error = None if _usable(result) else "AI reply was cut off or unreadable"
        except Exception as e:
            error = describe_ai_error(e)
        if error:
            coverage.ai.architecture_status = "failed"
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

    # ------------------------------------------------------------------

    def _calculate_risk_score(self, all_issues: list[Issue], llm_suggested_score=None) -> int:
        weights = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0}
        static_score = 0
        sec_bonus = 0
        for issue in all_issues:
            static_score += weights.get(issue.severity, 1)
            if issue.category == Category.SECURITY and issue.severity in (Severity.CRITICAL, Severity.HIGH):
                sec_bonus += 5
        static_component = min(100, static_score + sec_bonus)
        if isinstance(llm_suggested_score, (int, float)):
            llm_component = max(0, min(100, int(llm_suggested_score)))
            return min(100, max(static_component, llm_component))
        return static_component
