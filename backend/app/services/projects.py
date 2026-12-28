"""Projects: the products whose scans and findings belong together.

A project is found by its keys: the address of its repository, and the folders
it was scanned from. A folder at the top of a git checkout gets the key of its
`origin` remote too, so that it shares a project with scans of that address.
Histories that already exist are only joined when a person asks for it.
"""
import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

from app.core.config import settings
from app.services import database
from app.services.git_info import read_checkout, remote_key
from app.services.ingestion import is_remote

log = logging.getLogger(__name__)

# What stands for the source of a report that was added from a file.
IMPORTED = "imported:"


class ProjectNotFound(ValueError):
    """The message is safe to show."""


class AmbiguousProject(ProjectNotFound):
    pass


def _new(db: sqlite3.Connection, name: str) -> str:
    project_id = str(uuid.uuid4())
    db.execute("INSERT INTO projects (id, name, created_at) VALUES (?, ?, ?)",
               (project_id, name, datetime.now(UTC).isoformat(timespec="seconds")))
    return project_id


def _owner_of(db: sqlite3.Connection, key: str | None) -> str | None:
    row = db.execute("SELECT project_id FROM project_keys WHERE key = ?", (key,)).fetchone()
    return row["project_id"] if row else None


def _add_key(db: sqlite3.Connection, key: str, project_id: str) -> None:
    db.execute("INSERT OR IGNORE INTO project_keys (key, project_id) VALUES (?, ?)", (key, project_id))


def _address(source: str) -> tuple[str, str]:
    """The key of a source, without asking git, and the name for a new project."""
    source = source.strip()
    if is_remote(source):
        key = remote_key(source) or source
        return key, key.split("/", 3)[-1]
    path = Path(source).resolve()
    return str(path), path.name or str(path)


def _find_or_make(db: sqlite3.Connection, source: str, remote: str | None) -> str:
    """The project of a source. `remote` is the origin of a local checkout."""
    key, name = _address(source)
    by_key, by_remote = _owner_of(db, key), _owner_of(db, remote)
    if by_key and remote and by_remote != by_key:
        others = db.execute("SELECT 1 FROM project_keys WHERE project_id = ? AND key LIKE 'https://%'", (by_key,)).fetchone()
        if others:
            # The folder used to hold another repository.
            by_key = None
        elif not by_remote:
            _add_key(db, remote, by_key)
    project_id = by_key or by_remote or _new(db, name)
    for k in (key, remote):
        if k:
            _add_key(db, k, project_id)
    if remote:
        # When another project has this key, the person is asked whether to join the two.
        db.execute("UPDATE projects SET remote = ? WHERE id = ?", (remote, project_id))
    return project_id


def for_source(source: str) -> str:
    """The id of the project that a source belongs to. Makes the project when it is new."""
    remote = None if is_remote(source) else read_checkout(Path(source.strip()).resolve()).remote
    with database.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        return _find_or_make(db, source, remote)


def adopt_scans(db: sqlite3.Connection) -> None:
    """Give scans that an older version stored a project. Asks git nothing, because the folders may be gone."""
    rows = db.execute("SELECT DISTINCT trim(json_extract(request, '$.source')) AS source FROM scans "
                      "WHERE project_id IS NULL").fetchall()
    for row in rows:
        db.execute("UPDATE scans SET project_id = ? WHERE project_id IS NULL AND trim(json_extract(request, '$.source')) = ?",
                   (_find_or_make(db, row["source"] or "", None), row["source"]))


def keys(project_id: str) -> tuple[str, ...]:
    """Every name that false-positive marks of this project can have, the main one first."""
    with database.connect() as db:
        rows = db.execute("SELECT key FROM project_keys WHERE project_id = ? ORDER BY rowid", (project_id,)).fetchall()
    return (*(row["key"] for row in rows), f"project:{project_id}")


def keys_of_source(source: str) -> tuple[str, ...]:
    """Like `keys`, for a scan that is not stored. Never makes or upgrades a database."""
    own = [_address(source)[0]]
    if not is_remote(source) and (remote := read_checkout(Path(own[0])).remote):
        own.append(remote)
    if not database.exists():
        return tuple(own)
    marks = ", ".join("?" * len(own))
    try:
        db = sqlite3.connect((Path(settings.data_dir).expanduser() / "clarix.db").as_uri() + "?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return tuple(own)
    try:
        rows = db.execute("SELECT key FROM project_keys WHERE project_id IN "
                          f"(SELECT project_id FROM project_keys WHERE key IN ({marks}))", own).fetchall()
    except sqlite3.Error:  # from an older version, which has no projects
        return tuple(own)
    finally:
        db.close()
    return tuple(dict.fromkeys([*own, *(row[0] for row in rows)]))


def find(text: str) -> str:
    """The id of the project with this id, name, address or folder. Raises ProjectNotFound."""
    text = text.strip()
    with database.connect() as db:
        rows = db.execute("SELECT id, name FROM projects WHERE id = ? OR lower(name) = lower(?)", (text, text)).fetchall()
        if len(rows) > 1:
            raise AmbiguousProject(f"Several projects are called '{text}'. Use an id instead: "
                                   + ", ".join(row["id"] for row in rows))
        if rows:
            return rows[0]["id"]
        found = _owner_of(db, _address(text)[0]) if text else None
    if not found:
        raise ProjectNotFound(f"There is no project '{text}'.")
    return found


def find_or_create(name: str) -> tuple[str, bool]:
    """The project with this name, and whether it had to be made."""
    try:
        return find(name), False
    except AmbiguousProject:
        raise
    except ProjectNotFound:
        if not name.strip():
            raise
    with database.connect() as db:
        return _new(db, name.strip()), True


def exists(project_id: str) -> bool:
    with database.connect() as db:
        return db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is not None


def name_of(project_id: str) -> str:
    with database.connect() as db:
        return db.execute("SELECT name FROM projects WHERE id = ?", (project_id,)).fetchone()["name"]


def rename(project_id: str, name: str) -> None:
    with database.connect() as db:
        db.execute("UPDATE projects SET name = ? WHERE id = ?", (name, project_id))
    log.info("Project %s renamed", project_id)
