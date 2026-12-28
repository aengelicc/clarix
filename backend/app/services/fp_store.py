"""False-positive marks: findings that a person reviewed and wants left out.

A mark hides what one rule reports on one line of one file, recognised by the
line's text, or in the whole file. For an AI finding it goes by the text of the
description. The report still lists every hidden finding with the reason
that was given, so an auditor can see what was set aside.

Marks from older versions can lack a project, and then apply everywhere. They
have no scope, cover the whole file, and also hide a finding that was merged
with one of their rule, as they did when they were made.
"""
import hashlib
import logging
import os
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.json_store import JsonStore, in_data_dir

log = logging.getLogger(__name__)


def _marks_path() -> Path:
    override = os.environ.get("CLARIX_FP_MARKS_FILE")
    return Path(override) if override else in_data_dir("fp_marks.json")


_store = JsonStore(_marks_path)


def hash_description(description: str) -> str:
    return f"sha256:{hashlib.sha256(description.encode('utf-8')).hexdigest()}"


def _path(file_path: str) -> str:
    return file_path.replace("\\", "/")


# A project can have several names, such as its address and a folder. The first is used for new marks.
Project = str | Sequence[str] | None


def _names(project: Project) -> Sequence[str]:
    return (project,) if isinstance(project, str) else project or ()


def _in_project(mark: dict[str, Any], project: Project) -> bool:
    return mark.get("project") is None or mark["project"] in _names(project)


def list_marks(project: Project = None) -> list[dict[str, Any]]:
    """Every mark, or those that apply to one project."""
    return [m for m in _store.read().get("marks", []) if project is None or _in_project(m, project)]


def _matches(mark: dict[str, Any], file_path: str, rule_id: str | None, description_hash: str | None,
             line_hash: str | None, merged_rules: Sequence[str]) -> bool:
    if _path(mark["file_path"]) != _path(file_path):
        return False
    if rule_id is None:
        return description_hash is not None and mark.get("description_hash") == description_hash
    if not mark.get("scope") and mark.get("rule_id") in merged_rules:
        return True
    return mark.get("rule_id") == rule_id and mark.get("line_hash") in (None, line_hash)


def find_mark(file_path: str, rule_id: str | None = None, description_hash: str | None = None,
              project: Project = None, line_hash: str | None = None,
              merged_rules: Sequence[str] = ()) -> dict[str, Any] | None:
    """The mark that hides this finding, if there is one.

    `rule_id` is the main rule of the finding, and `merged_rules` are the others that reported it.
    """
    if not file_path:
        return None
    return next((m for m in _store.read().get("marks", [])
                 if _in_project(m, project) and _matches(
                     m, file_path, rule_id, description_hash, line_hash, merged_rules)), None)


def add_mark(file_path: str, reason: str = "", rule_id: str | None = None, description_hash: str | None = None,
             marked_by: str = "user", project: Project = None, description: str | None = None,
             line_hash: str | None = None, line: int | None = None) -> dict[str, Any]:
    """Add a mark and return it. A finding that is already marked keeps its first mark.

    A mark for a rule covers the whole file unless `line_hash` names one line.
    """
    if not file_path:
        raise ValueError("file_path is required")
    if (rule_id is None) == (description_hash is None):
        raise ValueError("Exactly one of rule_id (rules and scanners) or description_hash (AI findings) must be set.")
    with _store.lock:
        existing = find_mark(file_path, rule_id, description_hash, project, line_hash)
        if existing:
            return existing
        mark = {
            "id": str(uuid.uuid4()),
            "project": next(iter(_names(project)), None),
            "file_path": _path(file_path),
            "rule_id": rule_id,
            "description_hash": description_hash,
            "description": description,
            "scope": "finding" if rule_id is None else "line" if line_hash else "file",
            "line_hash": line_hash if rule_id else None,
            "line": line,
            "reason": reason,
            "marked_at": datetime.now(UTC).isoformat(),
            "marked_by": marked_by,
        }
        _store.write({"marks": [*list_marks(), mark]})
        log.info("False-positive mark %s added for %r in %r", mark["id"], rule_id or "an AI finding", mark["file_path"])
        return mark


def remove_mark(mark_id: str) -> bool:
    """Remove a mark. Returns False when there is none with this id."""
    with _store.lock:
        marks = list_marks()
        kept = [m for m in marks if m.get("id") != mark_id]
        if len(kept) == len(marks):
            return False
        _store.write({"marks": kept})
        log.info("False-positive mark %s removed", mark_id)
        return True
