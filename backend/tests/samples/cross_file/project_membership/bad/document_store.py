"""Where documents are kept."""
from dataclasses import dataclass, field

from web import HTTPError


@dataclass
class Document:
    id: int
    project_id: int
    title: str
    body: str
    comments: list[str] = field(default_factory=list)


DOCUMENTS: dict[int, Document] = {}


def load(document_id):
    document = DOCUMENTS.get(document_id)
    if document is None:
        raise HTTPError(404)
    return document


def remove(document_id):
    DOCUMENTS.pop(document_id, None)
