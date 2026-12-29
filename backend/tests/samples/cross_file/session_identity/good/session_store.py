"""Sessions, and what the person of a session may do.

They are short, so that a change of a role or a closed account counts within fifteen minutes.
"""
import secrets
import time

LENGTH_SECONDS = 15 * 60
SESSIONS: dict[str, dict] = {}


def start_session(person):
    """`person` has the email and the role that count for this session."""
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"email": person["email"], "role": person["role"], "ends": time.time() + LENGTH_SECONDS}
    return token


def may_manage(token):
    session = SESSIONS.get(token)
    if session is None or session["ends"] <= time.time():
        SESSIONS.pop(token, None)
        return False
    return session["role"] == "admin"
