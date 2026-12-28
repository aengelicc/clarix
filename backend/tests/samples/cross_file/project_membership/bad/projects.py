"""Projects and the people who work on them."""
from web import HTTPError

MEMBERS: dict[int, set[int]] = {}


def add_member(project_id, user_id):
    MEMBERS.setdefault(project_id, set()).add(user_id)


def project_for(user, project_id):
    """The members of a project, for one of them. Others get the same answer as for a project that does not exist."""
    members = MEMBERS.get(project_id, set())
    if user.id not in members:
        raise HTTPError(404)
    return members
