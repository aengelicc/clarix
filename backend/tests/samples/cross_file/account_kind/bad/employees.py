"""New employees."""
from users import create_user


def add_employee(email):
    return create_user(email, kind="employee")
