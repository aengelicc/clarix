"""Accounts of the shop."""
from dataclasses import dataclass


@dataclass
class Account:
    id: int
    email: str
    password_hash: str
    active: bool


ACCOUNTS: dict[str, Account] = {}


def find_account(email):
    return ACCOUNTS.get(email.lower())
