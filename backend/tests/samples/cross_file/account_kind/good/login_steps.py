"""The step after the password was checked."""
from two_factor import two_factor_missing


def next_page(user):
    if two_factor_missing(user):
        return "/set-up-two-factor"
    return "/customers"
