"""The way back from the identity provider."""
from directory import member_for
from provider import read_id_token
from session_store import start_session


class NotAMember(Exception):
    pass


def finish_sso(id_token):
    claims = read_id_token(id_token)
    member = member_for(claims["sub"])
    if member is None:
        raise NotAMember
    return start_session({"email": member.email, "role": member.role})
