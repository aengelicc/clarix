"""Links that a member makes to show one document to people without an account."""
import secrets

from document_store import load
from projects import project_for
from web import HTTPError, route, signed_in

LINKS: dict[str, int] = {}


@route("POST", "/documents/<id>/link")
@signed_in
def make_link(request, document_id):
    document = load(document_id)
    project_for(request.user, document.project_id)
    token = secrets.token_urlsafe(32)
    LINKS[token] = document.id
    return {"url": f"/shared/{token}"}


@route("GET", "/shared/<token>")
def open_link(request, token):
    """Anyone with the link may read. That is what the member made it for."""
    if token not in LINKS:
        raise HTTPError(404)
    document = load(LINKS[token])
    return {"title": document.title, "body": document.body}
