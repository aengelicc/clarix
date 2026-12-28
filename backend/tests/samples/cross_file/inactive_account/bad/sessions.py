"""Sessions of signed-in people."""
import secrets

SESSIONS: dict[str, int] = {}


def create_session(account_id):
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = account_id
    return token
