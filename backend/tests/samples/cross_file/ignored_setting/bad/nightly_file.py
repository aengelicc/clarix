"""The file that goes to the partner every night."""
import json

from orders import orders_between


def nightly_file(day):
    rows = orders_between(day, day)
    return "\n".join(json.dumps(r) for r in rows)
