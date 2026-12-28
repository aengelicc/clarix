"""Sign in with a password."""
from accounts import find_account
from hashing import matches
from sessions import create_session


class SignInError(Exception):
    pass


def sign_in(email, password):
    account = find_account(email)
    if account is None or not matches(password, account.password_hash):
        raise SignInError("Wrong email or password")
    if not account.active:
        raise SignInError("This account is closed")
    return create_session(account.id)
