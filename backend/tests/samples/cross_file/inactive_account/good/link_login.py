"""Sign in with a link that was sent by email."""
from accounts import find_account
from links import use_link
from sessions import create_session


class LinkError(Exception):
    pass


def sign_in_with_link(code):
    email = use_link(code)
    account = find_account(email) if email else None
    if account is None:
        raise LinkError("This link does not work any more")
    if not account.active:
        raise LinkError("This account is closed")
    return create_session(account.id)
