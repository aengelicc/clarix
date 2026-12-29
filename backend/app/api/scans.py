"""API routes for background scans, their fix plans, comparisons and audit reports."""
import hashlib
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response

from app.api.analysis import check_source
from app.core.auth import is_local_request
from app.core.config import settings
from app.core.fp_models import FindingMark, FPMark
from app.core.models import (
    AIReviewRequest,
    AnalyzeRequest,
    ConfirmedRequest,
    PlanRequest,
    ProjectReport,
    RescanRequest,
    ScanSummary,
)
from app.services import fp_store, history, lifetime, load_jobs, projects, report_files, scans
from app.services.ai_review import (
    AIModel,
    AIReviewEstimate,
    RescanEstimate,
    add_costs,
    estimate,
    estimate_rescan,
    estimate_resume,
    models,
)
from app.services.compare import Comparison, compare, findings, load_report
from app.services.fix_plan import FixPlan, add_ai_steps, build_plan, plan_markdown
from app.services.load_test import LOCAL_HOSTS, LoadTestError, LoadTestRequest, check_hosts, hosts_from_settings
from app.services.pipeline import (
    ScanError,
    build_llm,
    check_request,
    choose_models,
    scan_mode,
    server_deep_model,
    server_model,
)
from app.services.topic_review import OldFinding, estimate_old_check

router = APIRouter()

_NO_LIMIT = 1_000_000  # files
_ASK_FIRST = ("This scan uses AI, which costs money. Reload the page to see the estimate before it starts. "
              "With the API, send confirm_cost.")
_BUSY = "This scan is still running. Cancel it first."


def _check(request: AnalyzeRequest, http_request: Request) -> None:
    check_source(request, http_request)
    try:
        check_request(request)
    except ScanError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


def _get(scan_id: str) -> ScanSummary:
    scan = scans.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


def _source(scan_id: str) -> str:
    return _get(scan_id).source.strip()


@router.post("/scans", response_model=ScanSummary, status_code=202)
def start_scan(request: AnalyzeRequest, http_request: Request):
    """Start a scan in the background."""
    _check(request, http_request)
    return _get(scans.start(request))


@router.get("/scans", response_model=list[ScanSummary])
def list_scans():
    """List scans, newest first."""
    return scans.list_all()


@router.get("/scans/{scan_id}", response_model=ScanSummary)
def get_scan(scan_id: str):
    return _get(scan_id)


@router.get("/scans/{scan_id}/report")
def get_scan_report(scan_id: str):
    """Return the scan's latest ProjectReport."""
    report = scans.get_report(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="This scan has no report.")
    return Response(content=report, media_type="application/json")


@router.post("/scans/{scan_id}/resume", response_model=ScanSummary, status_code=202)
def resume_scan(scan_id: str, body: ConfirmedRequest, http_request: Request):
    """Run a scan again with its settings, reusing the AI replies it already has.

    Keys are never saved, so send them again unless the server has its own.
    A scan with AI is refused without `confirm_cost`, so that nothing is spent by accident.
    """
    request = _request(scan_id)
    changes = {"api_key": body.api_key, "github_pat": body.github_pat, **_confirmed(request, body)}
    return _resume(scan_id, request.model_copy(update=changes), http_request)


@router.get("/scans/{scan_id}/resume", response_model=RescanEstimate)
def estimate_resuming(scan_id: str):
    """Whether resuming uses the AI, and what it can cost. Costs nothing."""
    request, scan = _request(scan_id), _get(scan_id)
    if scan_mode(request) == "static":
        return RescanEstimate(uses_ai=False)
    report, earlier = _report_or_none(scan_id), _report_or_none(scans.previous_id(scan_id))
    provider, model, deep_model = _provider_and_models(request)
    found = estimate_resume(report, earlier, scan.updated_at, request, provider, model, deep_model)
    return _add_old_check(found, scan_id, report or earlier, request)


def _request(scan_id: str) -> AnalyzeRequest:
    request = scans.get_request(scan_id)
    if not request:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return request


def _confirmed(request: AnalyzeRequest, body: ConfirmedRequest) -> dict[str, float | None]:
    """The spending limit to change. Refuses a scan with AI when nobody said yes to the cost."""
    if scan_mode(request) == "static":
        return {}
    if not body.confirm_cost:
        raise HTTPException(status_code=409, detail=_ASK_FIRST)
    return {"max_cost_usd": body.max_cost_usd} if "max_cost_usd" in body.model_fields_set else {}


def _provider_and_models(request: AnalyzeRequest) -> tuple[str, str, str | None]:
    provider = (request.llm_provider or settings.llm_provider).lower()
    return provider, *choose_models(provider, request.llm_model, request.llm_deep_model)


def _report_or_none(scan_id: str | None) -> ProjectReport | None:
    text = scans.get_report(scan_id) if scan_id else None
    return load_report(text) if text else None


def _resume(scan_id: str, request: AnalyzeRequest, http_request: Request) -> ScanSummary:
    _check(request, http_request)
    try:
        scans.resume(scan_id, request)
    except scans.ScanBusy:
        raise HTTPException(status_code=409, detail=_BUSY) from None
    return _get(scan_id)


@router.post("/scans/{scan_id}/rescan", response_model=ScanSummary, status_code=202)
def rescan(scan_id: str, body: RescanRequest, http_request: Request):
    """Scan the same code again with the same settings, as a new scan. The earlier report is kept.

    A scan with AI is refused without `confirm_cost`, so that nothing is spent by accident.
    """
    request = _request(scan_id)
    changes = {"api_key": body.api_key, "github_pat": body.github_pat, "label": None,
               **({"analysis_mode": "static"} if body.without_ai else _confirmed(request, body))}
    return start_scan(request.model_copy(update=changes), http_request)


def _open_ai_findings(scan_id: str) -> list[OldFinding]:
    scan = scans.get(scan_id)
    return history.open_ai_findings(scan.project_id) if scan and scan.project_id and settings.cross_file_review_enabled else []


def _old_check(report: ProjectReport, old: list[OldFinding], model: str) -> tuple[int, int, float | None]:
    """At most what checking the open AI findings of the project takes: (findings, requests, cost)."""
    files = {fa.file_path.replace("\\", "/"): fa.token_count for fa in report.file_analyses if fa.analyzed}
    return estimate_old_check(files, old, model, settings.old_findings_max, settings.old_findings_max_cost_usd)


def _add_old_check(found: RescanEstimate, scan_id: str, report: ProjectReport | None, request: AnalyzeRequest) -> RescanEstimate:
    if report and request.analysis_mode != "bundle" and found.requests:
        found.old_findings, requests, found.old_findings_cost_usd = _old_check(report, _open_ai_findings(scan_id), found.model)
        found.requests += requests
        found.cost_usd = add_costs([found.cost_usd, found.old_findings_cost_usd])
    return found


@router.get("/scans/{scan_id}/rescan", response_model=RescanEstimate)
def estimate_scanning_again(scan_id: str):
    """Whether scanning again uses the AI, and what it can cost. Costs nothing."""
    request = _request(scan_id)
    if scan_mode(request) == "static":
        return RescanEstimate(uses_ai=False)
    provider, model, deep_model = _provider_and_models(request)
    report = _report_or_none(scan_id)
    return _add_old_check(estimate_rescan(report, request, provider, model, deep_model), scan_id, report, request)


@router.get("/ai-models", response_model=list[AIModel])
def list_ai_models(provider: Literal["anthropic", "openai"]):
    """The models to choose from, starting with the server's own."""
    return models(provider, server_model(provider), server_deep_model(provider))


@router.get("/scans/{scan_id}/ai-review", response_model=AIReviewEstimate)
def estimate_ai_review(scan_id: str, provider: Literal["anthropic", "openai"] | None = None):
    """What it takes to have an AI review the application code that it has not reviewed yet. Costs nothing."""
    name = provider or ("anthropic" if settings.llm_provider.lower() == "anthropic" else "openai")
    report = _report(scan_id)
    found = estimate(report, name, server_model(name), server_deep_model(name))
    old = _open_ai_findings(scan_id)
    for option in found.options:
        if option.requests:
            option.old_findings, requests, amount = _old_check(report, old, option.model)
            option.requests += requests
            option.cost_usd = add_costs([option.cost_usd, amount])
    return found


@router.post("/scans/{scan_id}/ai-review", response_model=ScanSummary, status_code=202)
def continue_ai_review(scan_id: str, body: AIReviewRequest, http_request: Request):
    """Run a scan again with an AI review of all application code, reusing the AI replies it already has."""
    request = scans.get_request(scan_id)
    if not request:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _resume(scan_id, request.model_copy(update={
        **body.model_dump(), "analysis_mode": "per_file", "static_only": False, "max_files": _NO_LIMIT, "ai_scope": "app",
    }), http_request)


def _report(scan_id: str) -> ProjectReport:
    text = scans.get_report(scan_id)
    if text is None:
        raise HTTPException(status_code=404, detail="This scan has no report.")
    return load_report(text)


def _plan(scan_id: str, framework: str | None) -> FixPlan:
    """The saved AI plan if it is about the current report, or else the free one."""
    report = _report(scan_id)
    saved = scans.get_plan(scan_id, framework)
    if saved and saved.report_generated_at == report.generated_at:
        return saved
    try:
        return build_plan(report, framework)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/scans/{scan_id}/plan", response_model=FixPlan)
def get_plan(scan_id: str, framework: str | None = None):
    """The fix plan. Without an AI plan it has built-in advice, and says what an AI plan would send."""
    return _plan(scan_id, framework)


@router.get("/scans/{scan_id}/plan.md")
def get_plan_markdown(scan_id: str, framework: str | None = None):
    return Response(content=plan_markdown(_plan(scan_id, framework)), media_type="text/markdown; charset=utf-8")


@router.post("/scans/{scan_id}/plan", response_model=FixPlan)
def make_ai_plan(scan_id: str, body: PlanRequest):
    """Ask the AI for specific fix steps and save the plan. Replies already paid for are reused."""
    report = _report(scan_id)
    try:
        plan = build_plan(report, body.framework)
        llm = build_llm(body.llm_provider, body.api_key)
        llm = llm.deep or llm
    except (ScanError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    plan = add_ai_steps(plan, report, llm)
    if plan.ai.status != "failed":
        scans.save_plan(scan_id, plan)
    return plan


def _compare(scan_id: str, report: ProjectReport, baseline: str | None) -> Comparison | None:
    """Compare with the given scan, or with the one before. None when there is no earlier scan."""
    _get(scan_id)
    baseline = baseline or scans.previous_id(scan_id)
    if not baseline:
        return None
    try:
        return compare(_report(baseline), report)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/scans/{scan_id}/comparison", response_model=Comparison | None)
def get_comparison(scan_id: str, baseline: str | None = None):
    """What was fixed, what is left and what is new since an earlier scan."""
    return _compare(scan_id, _report(scan_id), baseline)


@router.get("/scans/{scan_id}/audit-report")
def get_audit_report(scan_id: str, baseline: str | None = None, framework: str | None = None, format: report_files.ReportFormat = "html",
                     detail: report_files.Detail = "serious"):
    """The report on a scan as one file, for one framework or all of them.

    HTML is for an auditor. PDF and Word start with a page for people who decide, and take `detail`. They count like
    the history of the project, unless another scan than the one before is chosen to compare with.
    """
    report = _report(scan_id)
    comparison = _compare(scan_id, report, baseline)
    from_history = format != "html" and comparison is not None and baseline in (None, scans.previous_id(scan_id))
    try:
        saved = scans.get_report(scan_id) or ""
        file = report_files.write_report(format, report, comparison, framework, detail,
                                         hashlib.sha256(saved.encode()).hexdigest(), load_jobs.latest_result(_source(scan_id)),
                                         lifetime.state_after(scan_id) if from_history else None)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    return Response(
        content=file, media_type=report_files.MEDIA_TYPES[format],
        headers={"Content-Disposition": f'attachment; filename="clarix-{"audit-" if format == "html" else ""}report.{format}"',
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"},
    )


# --- false positives -----------------------------------------------------------


@router.get("/scans/{scan_id}/false-positives", response_model=list[FPMark])
def list_false_positives(scan_id: str):
    """The marks that the next scan of this code will apply."""
    return [FPMark(**m) for m in fp_store.list_marks(projects.keys(_get(scan_id).project_id))]


@router.post("/scans/{scan_id}/false-positives", response_model=FPMark, status_code=201)
def mark_false_positive(scan_id: str, body: FindingMark):
    """Leave a finding out of later scans of this code. They still list it, with the reason."""
    scan = _get(scan_id)
    matches = [i for i in findings(_report(scan_id))
               if (i.file, i.rule_id, i.description) == (body.file, body.rule_id, body.description)
               and body.line_hash in (None, i.line_hash)]
    if not matches:
        raise HTTPException(status_code=404, detail="This finding is not in the report.")
    issue = matches[0]
    by_line = bool(body.rule_id) and body.scope != "file" and bool(body.scope or issue.line_hash)
    if by_line and not issue.line_hash:
        raise HTTPException(status_code=400, detail="This finding has no line to recognise, so mark the whole file.")
    if by_line and len({i.line_hash for i in matches}) > 1:
        raise HTTPException(status_code=400, detail="Several lines have this finding. Send the line_hash of one of them.")
    mark = fp_store.add_mark(
        body.file, reason=body.reason, rule_id=body.rule_id, project=projects.keys(scan.project_id),
        description=body.description, line_hash=issue.line_hash if by_line else None, line=issue.line if by_line else None,
        description_hash=None if body.rule_id else fp_store.hash_description(body.description),
    )
    history.sync_marks()
    return FPMark(**mark)


# --- load tests -------------------------------------------------------------------


@router.get("/scans/{scan_id}/load-tests", response_model=list[load_jobs.LoadTest])
def list_load_tests(scan_id: str):
    """Load tests of the application that this code is for, newest first."""
    return load_jobs.list_for(_source(scan_id))


@router.post("/scans/{scan_id}/load-tests", response_model=load_jobs.LoadTest, status_code=202)
def start_load_test(scan_id: str, body: LoadTestRequest, http_request: Request):
    """Start a load test. It can only go to hosts in LOAD_TEST_HOSTS, or to this machine for people who sit at it."""
    source = _source(scan_id)
    allowed = hosts_from_settings() if settings.load_test_hosts else LOCAL_HOSTS if is_local_request(http_request) else ()
    try:
        check_hosts(body.urls, allowed)
        return load_jobs.start(source, body, list(allowed))
    except LoadTestError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except load_jobs.LoadTestBusy:
        raise HTTPException(status_code=409, detail="Another load test is running. Wait for it to finish.") from None


@router.post("/load-tests/{test_id}/cancel", status_code=204)
def cancel_load_test(test_id: str):
    load_jobs.cancel(test_id)


@router.delete("/load-tests/{test_id}", status_code=204)
def delete_load_test(test_id: str):
    load_jobs.delete(test_id)


@router.post("/scans/{scan_id}/cancel", response_model=ScanSummary)
def cancel_scan(scan_id: str):
    """Stop a scan. AI calls already under way finish and are kept."""
    scans.cancel(scan_id)
    return _get(scan_id)


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str):
    """Delete a scan and its report. The history of the project keeps what the scan found and fixed."""
    _get(scan_id)
    try:
        scans.delete(scan_id)
    except scans.ScanBusy:
        raise HTTPException(status_code=409, detail=_BUSY) from None
