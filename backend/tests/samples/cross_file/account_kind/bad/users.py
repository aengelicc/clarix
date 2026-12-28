"""User accounts."""
from dataclasses import dataclass


@dataclass
class User:
    email: str
    kind: str
    totp_secret: str | None = None


USERS: dict[str, User] = {}


def create_user(email, kind):
    user = User(email=email, kind=kind)
    USERS[email] = user
    return user
