"""Changing what a member may do."""
from access import ALLOWED, allowed, forget
from db import change


def change_role(actor_id, team_id, user_id, role):
    if "manage" not in allowed(actor_id, team_id):
        raise PermissionError("Only an owner can change roles.")
    if role not in ALLOWED:
        raise ValueError("There is no such role.")
    change("UPDATE members SET role = ? WHERE user_id = ? AND team_id = ?", role, user_id, team_id)
    forget(user_id, team_id)
