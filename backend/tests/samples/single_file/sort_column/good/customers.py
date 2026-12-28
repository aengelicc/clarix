"""The list of customers in the back office."""
import re
import sqlite3
from contextlib import closing

PAGE = 50


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def add_customer(db, name, city, email):
    with db:
        return db.execute("INSERT INTO customers (name, city, email) VALUES (?, ?, ?)", (name, city, email)).lastrowid


def find_customer(db, customer_id):
    with closing(db.execute("SELECT id, name, city, email FROM customers WHERE id = ?", (customer_id,))) as rows:
        row = rows.fetchone()
    return dict(row) if row else None


def _like(text):
    """`text` for LIKE, with its own wildcards taken literally."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def customers_page(db, search="", sort="name", descending=False, page=1):
    """`search`, `sort` and `page` come from the address of the page."""
    if not re.fullmatch(r"(?:id|name|city|created_at)", sort):
        raise ValueError("The list cannot be sorted by that.")
    direction = "DESC" if descending else "ASC"
    offset = (max(1, int(page)) - 1) * PAGE
    sql = (
        "SELECT id, name, city FROM customers "
        "WHERE name LIKE ? ESCAPE '\\' "
        f"ORDER BY {sort} {direction} LIMIT ? OFFSET ?"
    )
    with closing(db.execute(sql, (_like(search), PAGE, offset))) as rows:
        return [dict(r) for r in rows]


def count_customers(db, search=""):
    with closing(db.execute("SELECT COUNT(*) FROM customers WHERE name LIKE ? ESCAPE '\\'", (_like(search),))) as rows:
        return rows.fetchone()[0]


def cities(db):
    with closing(db.execute("SELECT city, COUNT(*) AS n FROM customers GROUP BY city ORDER BY n DESC")) as rows:
        return {r["city"]: r["n"] for r in rows}
