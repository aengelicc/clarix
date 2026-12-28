"""Two-factor sign-in. Everyone who can see customer data must use it."""

MUST_USE_TWO_FACTOR = {"employee", "admin", "contractor"}


def two_factor_missing(user):
    """Whether the person has to set up two-factor sign-in before going on."""
    return user.kind in MUST_USE_TWO_FACTOR and user.totp_secret is None
