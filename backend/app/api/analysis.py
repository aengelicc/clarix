"""API routes for code analysis."""
import asyncio
import contextlib
import json
import threading
import traceback
import uuid

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

# Per-job cancel events — keyed by job_id UUID. Never a global singleton.
_cancel_events: dict = {}
_cancel_events_lock = threading.Lock()


class _AnalysisCancelled(Exception):
    pass

from app.core.auth import require_local_scan_allowed
from app.core.config import settings
from app.core.models import AnalyzeRequest, AnalyzeResponse, ProjectReport
from app.services.analyzer import CodeAnalyzer
from app.services.file_utils import discover_files, no_files_message
from app.services.ingestion import IngestionError, RepoIngestor, is_remote
from app.services.llm import LLMClient
from app.services.sarif import build_sarif

router = APIRouter()


def _run_analysis(request: AnalyzeRequest, cancel_event: threading.Event | None = None,
                  on_progress=None) -> ProjectReport:
    """Run the full analysis pipeline: ingest, scan, optional LLM. Returns a ProjectReport.

    Raises HTTPException on error and ensures the ingestor is cleaned up.
    """
    ingestor = None
    try:
        pat = request.github_pat or settings.github_pat

        mode = "static" if request.static_only else request.analysis_mode

        if mode == "static":
            llm_client = None
        else:
            provider = request.llm_provider or settings.llm_provider
            # Explicit annotation: the four branches below may each yield None
            # from settings, so the type must be `str | None` even though the
            # `if request.api_key` branch happens to assign a `str`.
            api_key: str | None
            if request.api_key:
                api_key = request.api_key
            elif provider == "anthropic":
                api_key = settings.anthropic_api_key
            else:
                api_key = settings.openai_api_key
            if not api_key:
                raise HTTPException(
                    status_code=400,
                    detail="AI review needs an API key. Add one in Analysis Settings, or choose Static only.",
                )
            model = settings.anthropic_model if provider == "anthropic" else settings.openai_model
            llm_client = LLMClient(provider=provider, api_key=api_key, model=model)

        if on_progress:
            on_progress("Fetching repository...", 0, 0)
        ingestor = RepoIngestor(github_pat=pat)
        repo_path, source_type, repo_name = ingestor.ingest(request.source)

        if on_progress:
            on_progress("Listing files...", 0, 0)
        discovery = discover_files(repo_path, max_file_size_kb=settings.max_static_file_size_kb)
        if not discovery.files:
            raise HTTPException(status_code=400, detail=no_files_message(discovery))

        analyzer = CodeAnalyzer(
            llm_client,
            max_file_tokens=settings.max_file_tokens,
            cancel_event=cancel_event,
            frameworks=request.frameworks,
            cross_file_context=settings.cross_file_context_enabled,
            cross_file_context_max_tokens=settings.cross_file_context_max_tokens,
            max_ai_files=request.max_files or settings.max_files,
            max_ai_file_size_kb=request.max_file_size_kb or settings.max_file_size_kb,
        )
        return analyzer.analyze_repo(
            repo_path, discovery.files, repo_name, source_type,
            on_progress=on_progress, mode=mode, discovery=discovery,
        )
    except IngestionError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    finally:
        if ingestor:
            with contextlib.suppress(Exception):
                ingestor.cleanup()


def _check_source(request: AnalyzeRequest, http_request: Request) -> None:
    if not is_remote(request.source):
        require_local_scan_allowed(http_request)


def _log_internal_error(where: str) -> str:
    """Log the active exception; return a message that reveals nothing."""
    print(f"[{where}] analysis failed", flush=True)
    traceback.print_exc()
    return "Analysis failed due to an internal error. Check server logs for details."


@router.post("/analyze/cancel")
async def cancel_analysis(request: Request):
    try:
        body = await request.json()
        job_id = body.get("job_id") if isinstance(body, dict) else None
    except Exception:
        job_id = None
    if not job_id:
        raise HTTPException(status_code=400, detail="job_id is required")
    with _cancel_events_lock:
        event = _cancel_events.get(job_id)
    if event:
        event.set()
    return {"status": "cancelled"}


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze_repo(request: AnalyzeRequest, http_request: Request):
    """Analyze a GitHub repository or local folder."""
    _check_source(request, http_request)
    try:
        report = _run_analysis(request)
        return AnalyzeResponse(success=True, report=report)
    except HTTPException:
        raise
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
        _check_source(request, http_request)
        report = _run_analysis(request)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})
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


@router.post("/analyze/stream")
async def analyze_repo_stream(request: AnalyzeRequest, http_request: Request):
    """Analyze a repository and stream progress via Server-Sent Events."""
    _check_source(request, http_request)
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_running_loop()
    cancel_event = threading.Event()

    def on_progress(message: str, current: int = 0, total: int = 0):
        asyncio.run_coroutine_threadsafe(
            queue.put({"type": "progress", "message": message, "current": current, "total": total}),
            loop,
        )

    def run_sync():
        job_id = str(uuid.uuid4())
        with _cancel_events_lock:
            _cancel_events[job_id] = cancel_event

        # Notify client of the job ID immediately so it can cancel specifically
        asyncio.run_coroutine_threadsafe(
            queue.put({"type": "started", "job_id": job_id}), loop
        )

        error_msg = None
        report = None
        cancelled = False
        try:
            report = _run_analysis(request, cancel_event=cancel_event, on_progress=on_progress)
        except _AnalysisCancelled:
            cancelled = True
        except HTTPException as e:
            error_msg = str(e.detail)
        except Exception:
            error_msg = _log_internal_error(f"stream {job_id}")
        finally:
            with _cancel_events_lock:
                _cancel_events.pop(job_id, None)

        print(f"[stream] analysis done [{job_id}] — error={error_msg!r} report={'set' if report else 'None'}", flush=True)

        try:
            if cancelled:
                asyncio.run_coroutine_threadsafe(
                    queue.put({"type": "cancelled"}), loop
                ).result(timeout=10)
            elif error_msg:
                asyncio.run_coroutine_threadsafe(
                    queue.put({"type": "error", "message": error_msg}), loop
                ).result(timeout=15)
            elif report is None:
                asyncio.run_coroutine_threadsafe(
                    queue.put({"type": "error", "message": "Analyzer returned no report"}), loop
                ).result(timeout=15)
            else:
                print(f"[stream] serializing report [{job_id}]...", flush=True)
                report_dict = report.model_dump(mode="json")
                print(f"[stream] report serialized ({len(json.dumps(report_dict))} bytes), queuing complete event", flush=True)
                asyncio.run_coroutine_threadsafe(
                    queue.put({"type": "complete", "report": report_dict}), loop
                ).result(timeout=30)
                print(f"[stream] complete event queued [{job_id}]", flush=True)
        except Exception as e:
            print(f"[stream] exception delivering result [{job_id}]: {e}", flush=True)
            traceback.print_exc()
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(
                    queue.put({"type": "error", "message": "Failed to deliver result"}), loop
                ).result(timeout=10)
        finally:
            print(f"[stream] sending sentinel [{job_id}]", flush=True)
            try:
                asyncio.run_coroutine_threadsafe(queue.put(None), loop).result(timeout=10)
            except Exception as e:
                print(f"[stream] failed to send sentinel [{job_id}]: {e}", flush=True)
            print(f"[stream] run_sync complete [{job_id}]", flush=True)

    threading.Thread(target=run_sync, daemon=True).start()

    async def generate():
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                try:
                    yield f"data: {json.dumps(item)}\n\n"
                except Exception as e:
                    print(f"[stream] generator serialization error: {e}", flush=True)
                    yield f"data: {json.dumps({'type': 'error', 'message': 'Serialization error'})}\n\n"
                    break
        finally:
            # The client is gone or has its result: stop any AI calls still queued.
            cancel_event.set()

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
