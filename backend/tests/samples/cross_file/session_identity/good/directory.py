"""People who may use the application, and what they may do."""
from dataclasses import dataclass


@dataclass
class Member:
    id: int
    subject: str
    email: str
    role: str
    active: bool


MEMBERS: list[Member] = []


def member_for(subject):
    """The member that is linked to an identity at the provider."""
    return next((m for m in MEMBERS if m.subject == subject and m.active), None)
