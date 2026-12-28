"""Orders of customers."""

ORDERS: list[dict] = []


def orders_between(start, end):
    return [o for o in ORDERS if start <= o["day"] <= end]


def without_personal_data(order):
    return {**order, "name": "***", "email": "***"}
