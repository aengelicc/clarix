"""The database of the application."""
import sqlite3
import threading

connection = sqlite3.connect("team.db", check_same_thread=False)
_lock = threading.Lock()  # one thread at a time uses the connection


def query(sql, *values):
    with _lock:
        return connection.execute(sql, values).fetchall()


def change(sql, *values):
    with _lock, connection:
        connection.execute(sql, values)
