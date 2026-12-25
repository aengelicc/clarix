"""The SQLite file that holds scans and AI replies.

Everything lives in `settings.data_dir`. One server process owns that folder:
scans run inside the process, so a second server could not see or stop them.
"""
import os
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.core.config import settings

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL,
    request TEXT NOT NULL,
    repo_name TEXT,
    error TEXT,
    ai_unfinished INTEGER NOT NULL DEFAULT 0,
    report TEXT
);
CREATE TABLE IF NOT EXISTS plans (
    scan_id TEXT NOT NULL,
    framework TEXT NOT NULL,
    plan TEXT NOT NULL,
    PRIMARY KEY (scan_id, framework)
);
CREATE TABLE IF NOT EXISTS load_tests (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    request TEXT NOT NULL,
    error TEXT,
    result TEXT
);
CREATE TABLE IF NOT EXISTS ai_replies (
    key TEXT PRIMARY KEY,
    expires_at REAL NOT NULL,
    reply TEXT NOT NULL
);
"""

_owner: sqlite3.Connection | None = None


def data_dir() -> Path:
    path = Path(settings.data_dir).expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def clones_dir() -> Path:
    path = data_dir() / "clones"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    """Open the database for one transaction."""
    path = data_dir() / "clarix.db"
    if not path.exists():
        # Reports quote source code, so only this user may read them.
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(_SCHEMA)
        with connection:
            yield connection
    finally:
        connection.close()


def take_ownership() -> None:
    """Claim the data folder, then clean up after a server that was killed."""
    global _owner
    # The lock is held for as long as the process lives, however it ends.
    owner = sqlite3.connect(data_dir() / "server.lock", timeout=5, isolation_level=None, check_same_thread=False)
    try:
        owner.execute("BEGIN EXCLUSIVE")
    except sqlite3.OperationalError:
        owner.close()
        raise RuntimeError(
            f"Another Clarix server is using {data_dir()}. Stop it, run a single worker, or set another DATA_DIR."
        ) from None
    _owner = owner
    with connect() as db:
        db.execute("UPDATE scans SET status = 'interrupted' WHERE status IN ('queued', 'running')")
        db.execute("UPDATE load_tests SET status = 'interrupted' WHERE status = 'running'")
    shutil.rmtree(clones_dir(), ignore_errors=True)


def release_ownership() -> None:
    global _owner
    if _owner:
        _owner.close()
        _owner = None
