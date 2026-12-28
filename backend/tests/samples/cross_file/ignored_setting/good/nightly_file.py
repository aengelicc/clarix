"""The file that goes to the partner every night."""
import json

from orders import orders_between, without_personal_data
from settings import settings


def nightly_file(day):
    rows = orders_between(day, day)
    if settings.mask_personal_data:
        rows = [without_personal_data(r) for r in rows]
    return "\n".join(json.dumps(r) for r in rows)
