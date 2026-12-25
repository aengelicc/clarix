"""API routes for one-shot analysis and SARIF export. Background scans are in `scans.py`."""
import json
import logging

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.core.auth import require_local_scan_allowed
from app.core.models import AnalyzeRequest, AnalyzeResponse, ProjectReport
from app.services.ingestion import is_remote
from app.services.pipeline import ScanError, run_analysis
from app.services.sarif import build_sarif

router = APIRouter()
log = logging.getLogger(__name__)


def check_source(request: AnalyzeRequest, http_request: Request) -> None:
    if not is_remote(request.source):
        require_local_scan_allowed(http_request)


def _log_internal_error(where: str) -> str:
    """Log the active exception; return a message that reveals nothing."""
    log.exception("Analysis failed in %s", where)
    return "Analysis failed due to an internal error. Check server logs for details."


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze_repo(request: AnalyzeRequest, http_request: Request):
    """Analyze a GitHub repository or local folder."""
    check_source(request, http_request)
    try:
        report = run_analysis(request)
        return AnalyzeResponse(success=True, report=report)
    except ScanError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception:
        raise HTTPException(status_code=500, detail=_log_internal_error("analyze")) from None


@router.post("/analyze/sarif")
def analyze_repo_sarif(request: AnalyzeRequest, http_request: Request):
    """Analyze a repository and return SARIF 2.1.0 JSON.

    Returns 200 with a SARIF document on success. On analysis error, returns
    400/500 with a JSON `{"error": "..."}` body (SARIF consumers ignore bodies
    on 4xx, so failure shows up as a missing upload, not a broken report).
    """
    try:
        check_source(request, http_request)
        report = run_analysis(request)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})
    except ScanError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except Exception:
        return JSONResponse(status_code=500, content={"error": _log_internal_error("sarif")})

    sarif = build_sarif(report)
    body = json.dumps(sarif, ensure_ascii=False)
    filename = f"clarix-{report.repo_name or 'report'}.sarif"
    return Response(
        content=body,
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Type": "application/sarif+json; charset=utf-8",
        },
    )


@router.post("/report/sarif")
def report_to_sarif(report: ProjectReport):
    """Convert a ProjectReport (POSTed by the client) into SARIF 2.1.0 JSON.

    Useful for re-exporting an existing report without re-running the analysis.
    """
    sarif = build_sarif(report)
    body = json.dumps(sarif, ensure_ascii=False)
    filename = f"clarix-{report.repo_name or 'report'}.sarif"
    return Response(
        content=body,
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Type": "application/sarif+json; charset=utf-8",
        },
    )
