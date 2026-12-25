"""Which part of a project a file belongs to.

Findings in tests and documentation are reported, but the risk score, the
compliance results and the fix plan are about the application itself.
"""
import re
from typing import Literal

from app.services.codemap import TEST_CODE

Area = Literal["app", "tests", "docs"]

_DOCS = re.compile(r"\.(md|rst)$|^(docs?|documentation)/", re.IGNORECASE)
_DATA = re.compile(r"\.(json|xml)$", re.IGNORECASE)


def area(path: str) -> Area:
    path = path.replace("\\", "/")
    if TEST_CODE.search(path):
        return "tests"
    return "docs" if _DOCS.search(path) else "app"


def left_out_of_ai(path: str) -> str | None:
    """The kind of file that an AI review of the application leaves out, or None when it reads the file."""
    kind = area(path)
    if kind != "app":
        return kind
    return "data" if _DATA.search(path) else None
