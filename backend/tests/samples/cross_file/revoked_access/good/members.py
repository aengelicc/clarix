"""Who is in a team."""
from access import allowed, forget
from db import change, query
from mail import send


def list_members(actor_id, team_id):
    if "read" not in allowed(actor_id, team_id):
        raise PermissionError("Only members can see who is in a team.")
    return query("SELECT user_id, role FROM members WHERE team_id = ?", team_id)


def add_member(actor_id, team_id, user_id):
    if "manage" not in allowed(actor_id, team_id):
        raise PermissionError("Only an owner can add people.")
    change("INSERT INTO members (user_id, team_id, role) VALUES (?, ?, 'reader')", user_id, team_id)
    forget(user_id, team_id)
    send(user_id, "You were added to a team.")


def remove_member(actor_id, team_id, user_id):
    if "manage" not in allowed(actor_id, team_id):
        raise PermissionError("Only an owner can remove people.")
    change("DELETE FROM members WHERE user_id = ? AND team_id = ?", user_id, team_id)
    forget(user_id, team_id)
    send(user_id, "You were removed from a team.")
