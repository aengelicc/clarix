"""Reading and changing documents."""
from document_store import load, remove
from projects import project_for
from web import route, signed_in


@route("GET", "/documents/<id>")
@signed_in
def read_document(request, document_id):
    document = load(document_id)
    project_for(request.user, document.project_id)
    return {"title": document.title, "body": document.body, "comments": document.comments}


@route("POST", "/documents/<id>/title")
@signed_in
def rename_document(request, document_id):
    document = load(document_id)
    project_for(request.user, document.project_id)
    document.title = request.json["title"][:200]
    return {"title": document.title}


@route("DELETE", "/documents/<id>")
@signed_in
def delete_document(request, document_id):
    document = load(document_id)
    project_for(request.user, document.project_id)
    remove(document.id)
    return {}
