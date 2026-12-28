"""What a person may do in a team. Asked for on every request, so answers are kept in memory."""
from db import query

_known: dict[tuple[int, int], frozenset[str]] = {}

ALLOWED = {
    "reader": frozenset({"read"}),
    "editor": frozenset({"read", "write"}),
    "owner": frozenset({"read", "write", "manage"}),
}


def allowed(user_id, team_id):
    key = (user_id, team_id)
    if key not in _known:
        rows = query("SELECT role FROM members WHERE user_id = ? AND team_id = ?", user_id, team_id)
        _known[key] = ALLOWED[rows[0][0]] if rows else frozenset()
    return _known[key]


def forget(user_id, team_id):
    _known.pop((user_id, team_id), None)
