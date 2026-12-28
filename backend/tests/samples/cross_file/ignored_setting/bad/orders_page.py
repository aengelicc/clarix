"""The export button on the orders page."""
import csv
import io

from orders import orders_between, without_personal_data
from settings import settings


def export_orders(start, end):
    rows = orders_between(start, end)
    if settings.mask_personal_data:
        rows = [without_personal_data(r) for r in rows]
    out = io.StringIO()
    writer = csv.DictWriter(out, ["day", "name", "email", "total"])
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()
