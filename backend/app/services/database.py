"""The SQLite file that holds scans and AI replies.

Everything lives in `settings.data_dir`. One server process owns that folder:
scans run inside the process, so a second server could not see or stop them.
"""
import logging
import os
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from app.core.config import settings
from app.services.json_store import StoreError

log = logging.getLogger(__name__)

# What databases had before they carried a version number.
_FIRST_TABLES = """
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

# The history of a project outlives its reports. See app/services/history.py.
_HISTORY_TABLES = """
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    remote TEXT
);
CREATE TABLE project_keys (
    key TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects (id)
);
ALTER TABLE scans ADD COLUMN project_id TEXT;
ALTER TABLE scans ADD COLUMN history_status TEXT;
CREATE INDEX scans_project ON scans (project_id);
CREATE TABLE history_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects (id),
    scan_id TEXT NOT NULL,
    at TEXT NOT NULL,
    commit_sha TEXT,
    branch TEXT,
    uncommitted INTEGER NOT NULL DEFAULT 0,
    label TEXT,
    evidence BLOB NOT NULL,
    UNIQUE (project_id, at)
);
CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects (id),
    file TEXT NOT NULL,
    kind TEXT NOT NULL,
    line_hash TEXT,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX findings_project ON findings (project_id);
CREATE TABLE finding_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings (id),
    history_scan_id INTEGER,
    position INTEGER,
    at TEXT NOT NULL,
    event TEXT NOT NULL,
    severity TEXT,
    line INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    person TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    until TEXT,
    decided_on TEXT,
    by_mark INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX finding_events_finding ON finding_events (finding_id);
"""


def _run_all(db: sqlite3.Connection, statements: str) -> None:
    # Not executescript, which would end the transaction.
    for statement in statements.split(";"):
        if statement.strip():
            db.execute(statement)


def _add_history(db: sqlite3.Connection) -> None:
    from app.services.projects import adopt_scans  # it uses this module

    _run_all(db, _HISTORY_TABLES)
    adopt_scans(db)


# Each entry brings the database to the next version. Never change one that was released: add another.
_UPGRADES: list[Callable[[sqlite3.Connection], None]] = [
    lambda db: _run_all(db, _FIRST_TABLES),
    _add_history,
]

_owner: sqlite3.Connection | None = None


def data_dir() -> Path:
    path = Path(settings.data_dir).expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def clones_dir() -> Path:
    path = data_dir() / "clones"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def _version(db: sqlite3.Connection) -> int:
    return db.execute("PRAGMA user_version").fetchone()[0]


def _create_private(path: Path) -> None:
    # Reports quote source code, so only this user may read them.
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))


def _back_up(path: Path, version: int) -> None:
    copy = path.with_name(f"clarix-before-v{len(_UPGRADES)}-{datetime.now(UTC):%Y%m%d-%H%M%S-%f}.db")
    try:
        _create_private(copy)
        source, target = sqlite3.connect(path, timeout=30), sqlite3.connect(copy)
        try:
            source.backup(target)
        finally:
            source.close()
            target.close()
    except (OSError, sqlite3.Error) as e:
        copy.unlink(missing_ok=True)
        raise StoreError(f"The Clarix database was not upgraded, because it could not be copied first ({e}).") from e
    log.info("Database copied to %s before the upgrade from version %s", copy, version)


def _upgrade(db: sqlite3.Connection, path: Path) -> None:
    """Bring the database to the current version, all or nothing."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        version = _version(db)  # another process can have done it in the meantime
        if version < len(_UPGRADES):
            if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'scans'").fetchone():
                _back_up(path, version)
            for upgrade in _UPGRADES[version:]:
                upgrade(db)
            db.execute(f"PRAGMA user_version = {len(_UPGRADES)}")


def exists() -> bool:
    return (Path(settings.data_dir).expanduser() / "clarix.db").exists()


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    """Open the database for one transaction."""
    path = data_dir() / "clarix.db"
    if not path.exists():
        _create_private(path)
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        version = _version(connection)
        if version > len(_UPGRADES):
            raise StoreError("The Clarix database was made by a newer version of Clarix. Update Clarix to use it.")
        if version < len(_UPGRADES):
            _upgrade(connection, path)
        with connection:
            yield connection
    finally:
        connection.close()


def take_ownership() -> None:
    """Claim the data folder, then clean up after a server that was killed."""
    from app.services.projects import adopt_scans  # it uses this module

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
        adopt_scans(db)  # an older version can have run in between
    shutil.rmtree(clones_dir(), ignore_errors=True)


def release_ownership() -> None:
    global _owner
    if _owner:
        _owner.close()
        _owner = None
