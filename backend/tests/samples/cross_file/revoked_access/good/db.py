"""The database of the application."""
import sqlite3

connection = sqlite3.connect("team.db", check_same_thread=False)


def query(sql, *values):
    return connection.execute(sql, values).fetchall()


def change(sql, *values):
    with connection:
        connection.execute(sql, values)
