"""Load tests that run in the background, and their saved results.

Results belong to a source, like scans do, so every scan of the same code can
show them. Request headers can hold a login, so they are never saved.
"""
import logging
import threading
import uuid
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel

from app.services import database
from app.services.load_test import LoadTestError, LoadTestRequest, LoadTestResult, run
from app.services.processes import Cancelled

log = logging.getLogger(__name__)


class LoadTestBusy(Exception):
    """Another load test is running, and two at once would disturb each other."""


class LoadTest(BaseModel):
    id: str
    created_at: str
    status: Literal["running", "completed", "failed", "cancelled", "interrupted"]
    urls: list[str]
    error: str | None = None
    result: LoadTestResult | None = None
    # Progress, only while the test runs.
    message: str = ""
    current: int = 0
    total: int = 0


class _Job:
    def __init__(self, test_id: str):
        self.id = test_id
        self.cancel = threading.Event()
        self.progress = ("Starting...", 0, 0)


_running: _Job | None = None
_lock = threading.Lock()


def _finish(test_id: str, status: str, error: str | None = None, result: LoadTestResult | None = None) -> None:
    with database.connect() as db:
        db.execute("UPDATE load_tests SET status = ?, error = ?, result = ? WHERE id = ?",
                   (status, error, result.model_dump_json() if result else None, test_id))


def _run(job: _Job, request: LoadTestRequest, allowed_hosts: list[str]) -> None:
    global _running

    def on_progress(message: str, current: int, total: int) -> None:
        job.progress = (message, current, total)

    try:
        _finish(job.id, "completed", result=run(request, allowed_hosts, job.cancel, on_progress))
    except Cancelled:
        _finish(job.id, "cancelled")
    except LoadTestError as e:
        _finish(job.id, "failed", str(e))
    except Exception:
        log.exception("Load test %s failed", job.id)
        _finish(job.id, "failed", "The load test failed due to an internal error. Check server logs for details.")
    finally:
        with _lock:
            _running = None


def start(source: str, request: LoadTestRequest, allowed_hosts: list[str]) -> LoadTest:
    global _running
    job = _Job(str(uuid.uuid4()))
    with _lock:
        if _running:
            raise LoadTestBusy
        _running = job
    try:
        with database.connect() as db:
            db.execute(
                "INSERT INTO load_tests (id, source, created_at, status, request) VALUES (?, ?, ?, 'running', ?)",
                (job.id, source, datetime.now(UTC).isoformat(timespec="seconds"),
                 request.model_dump_json(exclude={"headers"})),
            )
        log.info("Load test of %s with up to %s users", ", ".join(request.urls), request.users[-1])
        threading.Thread(target=_run, args=(job, request, allowed_hosts), daemon=True).start()
    except BaseException:
        with _lock:
            _running = None
        raise
    return list_for(source)[0]


def cancel(test_id: str) -> None:
    with _lock:
        if _running and _running.id == test_id:
            _running.cancel.set()


def list_for(source: str) -> list[LoadTest]:
    """The load tests of one source, newest first."""
    with _lock:
        job = _running
    with database.connect() as db:
        rows = db.execute("SELECT * FROM load_tests WHERE source = ? ORDER BY created_at DESC, rowid DESC", (source,)).fetchall()
    tests = []
    for row in rows:
        message, current, total = job.progress if job and job.id == row["id"] and row["status"] == "running" else ("", 0, 0)
        tests.append(LoadTest(
            id=row["id"], created_at=row["created_at"], status=row["status"], error=row["error"],
            urls=LoadTestRequest.model_validate_json(row["request"]).urls,
            result=LoadTestResult.model_validate_json(row["result"]) if row["result"] else None,
            message=message, current=current, total=total,
        ))
    return tests


def latest_result(source: str) -> LoadTestResult | None:
    return next((t.result for t in list_for(source) if t.result), None)


def delete(test_id: str) -> None:
    with database.connect() as db:
        db.execute("DELETE FROM load_tests WHERE id = ? AND status != 'running'", (test_id,))
    log.info("Load test %s deleted", test_id)
