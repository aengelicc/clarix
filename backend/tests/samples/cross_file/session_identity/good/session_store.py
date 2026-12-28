"""Sessions, and what the person of a session may do."""
import secrets

SESSIONS: dict[str, dict] = {}


def start_session(person):
    """`person` has the email and the role that count for this session."""
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"email": person["email"], "role": person["role"]}
    return token


def may_manage(token):
    session = SESSIONS.get(token)
    return session is not None and session["role"] == "admin"
