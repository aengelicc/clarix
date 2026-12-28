"""Messages to people. A worker sends them."""
from db import change


def send(user_id, text):
    change("INSERT INTO outbox (user_id, text) VALUES (?, ?)", user_id, text)
