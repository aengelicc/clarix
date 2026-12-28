"""Invitations for people from outside, who get the same access as employees."""
from users import create_user


def accept_invitation(invitation):
    return create_user(invitation["email"], kind="contractor")
