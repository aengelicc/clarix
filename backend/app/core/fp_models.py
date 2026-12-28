"""Pydantic models for the false-positive tracking API."""
from typing import Literal

from pydantic import BaseModel, Field

MarkScope = Literal["line", "file", "finding"]


class FPMarkCreate(BaseModel):
    """Body for POST /api/fp-marks.

    Exactly one of `rule_id` or `description_hash` must be set:
    - `rule_id` for a static-scanner FP (e.g. "sec-secret-001")
    - `description_hash` for an LLM-detected FP (sha256 of description)
    """
    file_path: str = Field(..., min_length=1, description="Relative file path the mark applies to")
    reason: str = Field(default="", description="Free-text note for the team")
    rule_id: str | None = Field(default=None, description="Static-scanner rule id (e.g. 'sec-secret-001')")
    description_hash: str | None = Field(
        default=None, description="sha256 of the LLM issue description; use fp_store.hash_description()"
    )
    line_hash: str | None = Field(
        default=None, description="Of the finding. With it, a rule_id mark covers that line only; without it, the whole file"
    )
    marked_by: str = Field(default="user", description="Identity of the marker (user, ci, etc.)")
    project: str | None = Field(default=None, description="Repository or folder the mark is for. Empty means all.")


class FindingMark(BaseModel):
    """One finding of a report, as the report shows it."""
    file: str = Field(..., min_length=1)
    rule_id: str | None = None
    description: str
    line_hash: str | None = Field(default=None, description="Of the finding, when several lines have the same rule")
    scope: Literal["line", "file"] | None = Field(
        default=None, description="The line, or all that the rule reports in the file. Default: the line if there is a line_hash"
    )
    reason: str = Field(..., min_length=1, description="Shown to auditors")


class FPMark(BaseModel):
    id: str
    project: str | None = None  # none on marks from older versions, which apply everywhere
    file_path: str
    rule_id: str | None = None
    description_hash: str | None = None
    description: str | None = None  # of the finding that was marked
    # "finding" is one AI finding. None on marks from older versions, which cover a rule in the whole file.
    scope: MarkScope | None = None
    line_hash: str | None = None
    line: int | None = None  # where it was when it was marked
    reason: str = ""
    marked_at: str
    marked_by: str = "user"


class FPMarkList(BaseModel):
    marks: list[FPMark]
    count: int
