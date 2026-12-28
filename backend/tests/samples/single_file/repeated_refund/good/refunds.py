"""Paying customers back, all at once or in parts. The shop runs as one process."""
import threading
from dataclasses import dataclass, field
from decimal import Decimal

CENT = Decimal("0.01")


class RefundError(Exception):
    pass


@dataclass
class Order:
    id: int
    paid: Decimal
    currency: str
    refunds: list[Decimal] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def refunded(self):
        return sum(self.refunds, Decimal(0))


def parse_amount(text):
    try:
        amount = Decimal(text)
    except ArithmeticError:
        raise RefundError("That is not an amount.") from None
    if not amount.is_finite() or amount != amount.quantize(CENT):
        raise RefundError("That is not an amount.")
    return amount


def refund(order, text, clerk, provider):
    """Pay back a part of an order. The provider pays from the account of the shop, and does not know the order.

    A refund counts before the money is sent. If the answer of the provider is lost, it keeps counting, and a
    person looks up what became of it.
    """
    if not clerk.may_refund:
        raise PermissionError("You cannot make refunds.")
    amount = parse_amount(text)
    with order.lock:
        if amount <= 0:
            raise RefundError("The amount has to be more than zero.")
        if amount > order.paid - order.refunded:
            raise RefundError("The amount is more than what can be paid back.")
        order.refunds.append(amount)
        provider.pay_out(order.id, amount, order.currency)
    return amount


def summary(order):
    state = "none"
    if order.refunded:
        state = "all" if order.refunded == order.paid else "part"
    return {"order": order.id, "paid": str(order.paid), "refunded": str(order.refunded), "state": state}
