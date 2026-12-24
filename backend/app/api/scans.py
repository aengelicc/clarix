"""API routes for background scans."""
from fastapi import APIRouter, HTTPException, Request, Response

from app.api.analysis import check_source
from app.core.models import AnalyzeRequest, ResumeRequest, ScanSummary
from app.services import scans
from app.services.pipeline import ScanError, check_request

router = APIRouter()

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
def resume_scan(scan_id: str, keys: ResumeRequest, http_request: Request):
    """Run a scan again with its settings, reusing the AI replies it already has.

    Keys are never saved, so send them again unless the server has its own.
    """
    request = scans.get_request(scan_id)
    if not request:
        raise HTTPException(status_code=404, detail="Scan not found.")
    request = request.model_copy(update=keys.model_dump())
    _check(request, http_request)
    try:
        scans.resume(scan_id, request)
    except scans.ScanBusy:
        raise HTTPException(status_code=409, detail=_BUSY) from None
    return _get(scan_id)


@router.post("/scans/{scan_id}/cancel", response_model=ScanSummary)
def cancel_scan(scan_id: str):
    """Stop a scan. AI calls already under way finish and are kept."""
    scans.cancel(scan_id)
    return _get(scan_id)


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str):
    """Delete a scan and its report."""
    _get(scan_id)
    try:
        scans.delete(scan_id)
    except scans.ScanBusy:
        raise HTTPException(status_code=409, detail=_BUSY) from None
