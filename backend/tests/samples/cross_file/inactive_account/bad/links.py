"""Links that work once, for ten minutes."""
import secrets
import time

WAITING: dict[str, tuple[str, float]] = {}


def make_link(email):
    code = secrets.token_urlsafe(32)
    WAITING[code] = (email, time.time() + 600)
    return code


def use_link(code):
    email, until = WAITING.pop(code, ("", 0.0))
    return email if time.time() < until else None
