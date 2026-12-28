"""The files of a team."""
from access import allowed
from db import change, query


def read_file(user_id, team_id, name):
    if "read" not in allowed(user_id, team_id):
        raise PermissionError("Only members can read files.")
    rows = query("SELECT body FROM files WHERE team_id = ? AND name = ?", team_id, name)
    return rows[0][0] if rows else None


def write_file(user_id, team_id, name, body):
    if "write" not in allowed(user_id, team_id):
        raise PermissionError("Only editors can change files.")
    change("INSERT OR REPLACE INTO files (team_id, name, body) VALUES (?, ?, ?)", team_id, name, body)
