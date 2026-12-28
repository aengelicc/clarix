"""The first lines of a document, for the card that shows when the pointer is on a link."""
from document_store import load
from projects import project_for
from web import route, signed_in

LENGTH = 400


def shorten(text):
    text = " ".join(text.split())
    return text if len(text) <= LENGTH else text[:LENGTH].rsplit(" ", 1)[0] + "..."


@route("GET", "/previews/<id>")
@signed_in
def preview(request, document_id):
    document = load(document_id)
    project_for(request.user, document.project_id)
    return {"title": document.title, "text": shorten(document.body)}
