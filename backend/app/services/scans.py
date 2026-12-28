"""Background scans that outlive the browser tab and can be resumed.

A scan runs in its own thread and its state is kept in SQLite. Resuming runs
the scan again with the same settings. The static rules are quick to repeat,
and every AI reply already received is read back from disk (see `llm_cache`),
so only files without a reply, or changed since, are sent to the AI again.

API keys and tokens are held in memory while a scan runs and are never saved.
"""
import json
import logging
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.core.config import settings
from app.core.models import AnalyzeRequest, ProjectReport, ScanSummary
from app.services import database, history, projects
from app.services.analyzer import ScanCancelled
from app.services.fix_plan import FixPlan
from app.services.ingestion import is_remote
from app.services.pipeline import ScanError, run_analysis, scan_mode

log = logging.getLogger(__name__)

_SECRETS = {"api_key", "github_pat"}


class ScanBusy(Exception):
    """The scan is running, so it cannot be resumed or deleted."""


@dataclass
class _Job:
    cancel: threading.Event = field(default_factory=threading.Event)
    message: str = "Starting..."
    current: int = 0
    total: int = 0


# Load tests belong to a source, and go when no scan of it is left.
_DELETE_LOAD_TESTS = ("DELETE FROM load_tests WHERE status != 'running' AND source NOT IN "
                      "(SELECT trim(json_extract(request, '$.source')) FROM scans)")

_jobs: dict[str, _Job] = {}
_jobs_lock = threading.Lock()
_slots = threading.BoundedSemaphore(settings.max_concurrent_scans)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _set_status(scan_id: str, status: str, error: str | None = None) -> None:
    with database.connect() as db:
        db.execute("UPDATE scans SET status = ?, error = ?, updated_at = ? WHERE id = ?",
                   (status, error, _now(), scan_id))


def _save_report(scan_id: str, report: ProjectReport) -> None:
    text = report.model_dump_json()
    try:
        with database.connect() as db:
            _write_report(db, scan_id, report, text)
            row = db.execute("SELECT project_id, request FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row:
                status = history.add_stored(db, row["project_id"], scan_id, text, json.loads(row["request"]).get("label"))
                db.execute("UPDATE scans SET history_status = ? WHERE id = ?", (status, scan_id))
    except Exception:
        # The report can have cost money, so it is kept. The history takes it in the next time someone opens it.
        log.exception("Scan %s could not be added to the history", scan_id)
        with database.connect() as db:
            _write_report(db, scan_id, report, text)


def _write_report(db: sqlite3.Connection, scan_id: str, report: ProjectReport, text: str) -> None:
    db.execute(
        "UPDATE scans SET status = 'completed', error = NULL, updated_at = ?, "
        "repo_name = ?, report = ?, ai_unfinished = ?, history_status = NULL WHERE id = ?",
        (_now(), report.repo_name, text, _needs_ai_retry(report), scan_id),
    )


def store(report: ProjectReport, request: AnalyzeRequest, project_id: str) -> str | None:
    """Save a finished report, such as one made on the command line. None when the project has it already."""
    scan_id, now = str(uuid.uuid4()), _now()
    with database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        # Raises HistoryError before anything is saved.
        if not history.record(db, project_id, scan_id, report, request.label):
            return None
        db.execute(
            "INSERT INTO scans (id, created_at, updated_at, status, request, project_id) VALUES (?, ?, ?, 'completed', ?, ?)",
            (scan_id, history.time_of(report), now, request.model_dump_json(exclude=_SECRETS), project_id),
        )
        _write_report(db, scan_id, report, report.model_dump_json())
        db.execute("UPDATE scans SET history_status = 'recorded' WHERE id = ?", (scan_id,))
    return scan_id


def _needs_ai_retry(report: ProjectReport) -> bool:
    ai = report.coverage.ai if report.coverage else None
    return bool(ai and (ai.files_failed or ai.architecture_status == "failed" or any(s.failed for s in ai.steps)))


def _project_of(scan_id: str) -> str:
    with database.connect() as db:
        row = db.execute("SELECT project_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return row["project_id"]


def _run(scan_id: str, request: AnalyzeRequest, job: _Job) -> None:
    def on_progress(message: str, current: int = 0, total: int = 0) -> None:
        job.message, job.current, job.total = message, current, total

    has_slot = False
    try:
        while not (has_slot := _slots.acquire(timeout=0.5)):
            if job.cancel.is_set():
                raise ScanCancelled
            job.message = "Waiting for another scan to finish..."
        _set_status(scan_id, "running")
        project_id = _project_of(scan_id)
        history.catch_up(project_id)
        report = run_analysis(
            request, cancel_event=job.cancel, on_progress=on_progress,
            earlier_files=history.files_to_follow(project_id), project=projects.keys(project_id),
            old_findings=history.open_ai_findings(project_id),
        )
        _save_report(scan_id, report)
    except ScanCancelled:
        _set_status(scan_id, "cancelled")
    except ScanError as e:
        _set_status(scan_id, "failed", str(e))
    except Exception:
        log.exception("Scan %s failed", scan_id)
        _set_status(scan_id, "failed", "The scan failed due to an internal error. Check server logs for details.")
    finally:
        if has_slot:
            _slots.release()
        with _jobs_lock:
            _jobs.pop(scan_id, None)


def _launch(scan_id: str, request: AnalyzeRequest) -> None:
    job = _Job()
    with _jobs_lock:
        if scan_id in _jobs:
            raise ScanBusy
        _jobs[scan_id] = job
    try:
        _set_status(scan_id, "queued")
        # A daemon thread, so that stopping the server never waits for a scan.
        # The next start marks the scan as interrupted.
        threading.Thread(target=_run, args=(scan_id, request, job), daemon=True).start()
    except BaseException:
        with _jobs_lock:
            _jobs.pop(scan_id, None)
        raise


def start(request: AnalyzeRequest) -> str:
    scan_id = str(uuid.uuid4())
    now = _now()
    project_id = projects.for_source(request.source)
    with database.connect() as db:
        db.execute(
            "INSERT INTO scans (id, created_at, updated_at, status, request, project_id) VALUES (?, ?, ?, 'queued', ?, ?)",
            (scan_id, now, now, request.model_dump_json(exclude=_SECRETS), project_id),
        )
    _launch(scan_id, request)
    return scan_id


def get_request(scan_id: str) -> AnalyzeRequest | None:
    """The settings a scan was started with, without its keys."""
    with database.connect() as db:
        row = db.execute("SELECT request FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return AnalyzeRequest.model_validate_json(row["request"]) if row else None


def resume(scan_id: str, request: AnalyzeRequest) -> None:
    _launch(scan_id, request)
    with database.connect() as db:
        db.execute("UPDATE scans SET request = ? WHERE id = ?", (request.model_dump_json(exclude=_SECRETS), scan_id))


def cancel(scan_id: str) -> None:
    with _jobs_lock:
        job = _jobs.get(scan_id)
    if job:
        job.cancel.set()


def delete(scan_id: str) -> None:
    """Delete a scan and its report. What the history of the project says about it stays."""
    if (scan := get(scan_id)) and scan.has_report:
        history.catch_up(scan.project_id)
    with _jobs_lock:
        if scan_id in _jobs:
            raise ScanBusy
        with database.connect() as db:
            db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            db.execute("DELETE FROM plans WHERE scan_id = ?", (scan_id,))
            db.execute(_DELETE_LOAD_TESTS)
    log.info("Scan %s deleted", scan_id)


def delete_project(project_id: str) -> None:
    """Delete a project with its scans, reports and history. False-positive marks stay."""
    with _jobs_lock, database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        ids = [row["id"] for row in db.execute("SELECT id FROM scans WHERE project_id = ?", (project_id,))]
        if any(scan_id in _jobs for scan_id in ids):
            raise ScanBusy
        db.execute("DELETE FROM plans WHERE scan_id IN (SELECT id FROM scans WHERE project_id = ?)", (project_id,))
        db.execute("DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE project_id = ?)", (project_id,))
        for table in ("scans", "findings", "history_scans", "project_keys"):
            db.execute(f"DELETE FROM {table} WHERE project_id = ?", (project_id,))
        db.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        db.execute(_DELETE_LOAD_TESTS)
    log.info("Project %s deleted with %s scans", project_id, len(ids))


def _summary(row) -> ScanSummary:
    request = AnalyzeRequest(**json.loads(row["request"]))
    with _jobs_lock:
        job = _jobs.get(row["id"])
    return ScanSummary(
        id=row["id"], created_at=row["created_at"], updated_at=row["updated_at"], status=row["status"],
        source=request.source, project_id=row["project_id"], label=request.label,
        source_type="imported" if request.source.startswith(projects.IMPORTED) else "github" if is_remote(request.source) else "local",
        repo_name=row["repo_name"], analysis_mode=scan_mode(request),
        llm_provider=request.llm_provider or settings.llm_provider, error=row["error"],
        has_report=bool(row["has_report"]), ai_unfinished=bool(row["ai_unfinished"]),
        message="" if not job else "Stopping..." if job.cancel.is_set() else job.message,
        current=job.current if job else 0, total=job.total if job else 0,
    )


_SUMMARY_QUERY = """
    SELECT id, created_at, updated_at, status, request, repo_name, error, ai_unfinished, project_id,
           report IS NOT NULL AS has_report
    FROM scans
"""


def list_all() -> list[ScanSummary]:
    with database.connect() as db:
        rows = db.execute(_SUMMARY_QUERY + "ORDER BY created_at DESC, rowid DESC").fetchall()
    return [_summary(row) for row in rows]


def get(scan_id: str) -> ScanSummary | None:
    with database.connect() as db:
        row = db.execute(_SUMMARY_QUERY + "WHERE id = ?", (scan_id,)).fetchone()
    return _summary(row) if row else None


def get_report(scan_id: str) -> str | None:
    """The latest report as JSON text."""
    with database.connect() as db:
        row = db.execute("SELECT report FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return row["report"] if row else None


def previous_id(scan_id: str) -> str | None:
    """The scan of the same project before this one that has a report."""
    with database.connect() as db:
        row = db.execute(
            "SELECT earlier.id FROM scans AS earlier JOIN scans AS this ON this.id = ? "
            "WHERE earlier.report IS NOT NULL AND earlier.id != this.id "
            "AND (earlier.created_at, earlier.rowid) < (this.created_at, this.rowid) "
            "AND earlier.project_id = this.project_id "
            "ORDER BY earlier.created_at DESC, earlier.rowid DESC LIMIT 1", (scan_id,),
        ).fetchone()
    return row["id"] if row else None


def save_plan(scan_id: str, plan: FixPlan) -> None:
    with database.connect() as db:
        # Nothing is saved when the scan was deleted while the AI was working.
        db.execute(
            "INSERT OR REPLACE INTO plans (scan_id, framework, plan) SELECT id, ?, ? FROM scans WHERE id = ?",
            (plan.framework or "", plan.model_dump_json(), scan_id),
        )


def get_plan(scan_id: str, framework: str | None) -> FixPlan | None:
    with database.connect() as db:
        row = db.execute(
            "SELECT plan FROM plans WHERE scan_id = ? AND framework = ?", (scan_id, (framework or "").lower()),
        ).fetchone()
    return FixPlan.model_validate_json(row["plan"]) if row else None
