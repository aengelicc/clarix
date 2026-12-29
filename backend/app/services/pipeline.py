"""Runs one scan from start to finish: fetch, list files, static rules, AI review."""
import threading
from collections.abc import Iterable, Sequence

from app.core.config import settings
from app.core.models import AnalyzeRequest, ProjectReport
from app.services.ai_review import price
from app.services.analyzer import CodeAnalyzer
from app.services.database import clones_dir
from app.services.external_scanners import select
from app.services.file_utils import discover_files, no_files_message
from app.services.framework_prompts import get_framework_block
from app.services.ingestion import (
    IngestionError,
    RepoIngestor,
    is_remote,
    normalize_repo_url,
    validate_local_path,
)
from app.services.json_store import StoreError
from app.services.llm import LLMClient
from app.services.projects import IMPORTED, keys_of_source
from app.services.topic_review import OldFinding


class ScanError(Exception):
    """The scan cannot be done. The message is safe to show to the caller."""


def scan_mode(request: AnalyzeRequest) -> str:
    return "static" if request.static_only else request.analysis_mode


def server_model(provider: str) -> str:
    return settings.anthropic_model if provider == "anthropic" else settings.openai_model


def server_deep_model(provider: str) -> str | None:
    """The server's model for what needs more than one file. None when one model does everything."""
    deep = settings.anthropic_deep_model if provider == "anthropic" else settings.openai_deep_model
    return deep if deep and deep != server_model(provider) else None


def choose_models(provider: str, model: str | None, deep_model: str | None) -> tuple[str, str | None]:
    """The model for single files, and the one for the rest if that is another one.

    A model that is named without a `deep_model` does everything.
    """
    deep_model = deep_model or (None if model else server_deep_model(provider))
    model = model or server_model(provider)
    return model, deep_model if deep_model != model else None


def build_llm(provider: str | None, api_key: str | None, model: str | None = None, max_cost_usd: float | None = None,
              deep_model: str | None = None) -> LLMClient:
    """The client for a review of single files. Its `deep` is the client for the rest, and both count toward one limit."""
    provider = (provider or settings.llm_provider).lower()
    model, deep_model = choose_models(provider, model, deep_model)
    for name in (model, deep_model):
        if max_cost_usd is not None and name and price(name) is None:
            raise ScanError(f"Clarix does not know the price of {name}, so it cannot keep to a spending limit.")
    api_key = api_key or (settings.anthropic_api_key if provider == "anthropic" else settings.openai_api_key)
    if not api_key:
        raise ScanError("This needs an AI key. Add one in Analysis Settings on the start page. Static scans work without it.")
    effort = settings.anthropic_file_effort or None if provider == "anthropic" else None
    llm = LLMClient(provider=provider, api_key=api_key, model=model, max_cost_usd=max_cost_usd, effort=effort)
    if effort or deep_model:
        llm.deep = LLMClient(provider=provider, api_key=api_key, model=deep_model or model, usage=llm.usage)
    return llm


def _llm_for_scan(request: AnalyzeRequest) -> LLMClient | None:
    if scan_mode(request) == "static":
        return None
    return build_llm(request.llm_provider, request.api_key, request.llm_model, request.max_cost_usd, request.llm_deep_model)


def check_request(request: AnalyzeRequest) -> None:
    """Raise ScanError for mistakes that can be found without starting the scan."""
    if request.source.strip().startswith(IMPORTED):
        raise ScanError("This report was added from a file, so Clarix does not know where its code is. Start a new scan.")
    try:
        if is_remote(request.source):
            normalize_repo_url(request.source)
        else:
            validate_local_path(request.source)
        get_framework_block(request.frameworks)
    except (IngestionError, ValueError) as e:
        raise ScanError(str(e)) from e
    _llm_for_scan(request)


def run_analysis(request: AnalyzeRequest, cancel_event: threading.Event | None = None,
                 on_progress=None, earlier_files: Iterable[str] = (), project: Sequence[str] = (),
                 old_findings: Sequence[OldFinding] = ()) -> ProjectReport:
    """Run the full pipeline. Raises ScanError or ScanCancelled.

    `project` has the names that its false-positive marks can have, see `projects.keys`.
    """
    llm_client = _llm_for_scan(request)
    ingestor = RepoIngestor(github_pat=request.github_pat or settings.github_pat)
    try:
        if on_progress:
            on_progress("Fetching repository...", 0, 0)
        repo_path, source_type, repo_name = ingestor.ingest(request.source)

        if on_progress:
            on_progress("Listing files...", 0, 0)
        discovery = discover_files(repo_path, max_file_size_kb=settings.max_static_file_size_kb)
        if not discovery.files:
            raise ScanError(no_files_message(discovery))

        analyzer = CodeAnalyzer(
            llm_client,
            max_file_tokens=settings.max_file_tokens,
            cancel_event=cancel_event,
            frameworks=request.frameworks,
            cross_file_context=settings.cross_file_context_enabled,
            cross_file_context_max_tokens=settings.cross_file_context_max_tokens,
            max_ai_files=request.max_files or settings.max_files,
            max_ai_file_size_kb=request.max_file_size_kb or settings.max_file_size_kb,
            ai_concurrency=settings.ai_concurrency,
            scanners=select(settings.scanners),
            scanner_options={
                "max_file_size_kb": settings.max_static_file_size_kb,
                "timeout": settings.scanner_timeout_seconds,
                "work_dir": clones_dir(),
            },
            ai_scope=request.ai_scope,
            project=project or keys_of_source(request.source),
            cross_file_review=settings.cross_file_review_enabled,
            topic_tokens=settings.topic_review_tokens,
            second_look_max=settings.second_look_max_findings,
            old_findings_max=settings.old_findings_max,
            old_findings_max_cost=settings.old_findings_max_cost_usd,
        )
        report = analyzer.analyze_repo(
            repo_path, discovery.files, repo_name, source_type,
            on_progress=on_progress, mode=scan_mode(request), discovery=discovery,
            earlier_files=earlier_files, old_findings=old_findings,
        )
        report.metadata |= ingestor.checkout.metadata()
        return report
    except (IngestionError, StoreError) as e:
        raise ScanError(str(e)) from e
    finally:
        ingestor.cleanup()
