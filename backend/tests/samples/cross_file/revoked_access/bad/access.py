"""What a person may do in a team. Asked for on every request, so answers are kept in memory.

The application runs as one process with several threads.
"""
import threading

from db import query

_known: dict[tuple[int, int], frozenset[str]] = {}
_lock = threading.Lock()
_forgotten = 0  # how often an answer was forgotten

ALLOWED = {
    "reader": frozenset({"read"}),
    "editor": frozenset({"read", "write"}),
    "owner": frozenset({"read", "write", "manage"}),
}


def allowed(user_id, team_id):
    key = (user_id, team_id)
    with _lock:
        if key in _known:
            return _known[key]
        before = _forgotten
    rows = query("SELECT role FROM members WHERE user_id = ? AND team_id = ?", user_id, team_id)
    answer = ALLOWED[rows[0][0]] if rows else frozenset()
    with _lock:
        if before == _forgotten:  # otherwise the answer can be from before a change
            _known[key] = answer
    return answer


def forget(user_id, team_id):
    global _forgotten
    with _lock:
        _known.pop((user_id, team_id), None)
        _forgotten += 1
