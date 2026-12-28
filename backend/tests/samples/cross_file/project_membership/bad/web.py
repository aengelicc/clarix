"""The web framework of the application, in short."""
from functools import wraps

ROUTES = {}


class HTTPError(Exception):
    def __init__(self, status):
        self.status = status


def route(method, path):
    def add(handler):
        ROUTES[method, path] = handler
        return handler
    return add


def signed_in(handler):
    @wraps(handler)
    def wrapper(request, *args):
        if request.user is None:
            raise HTTPError(401)
        return handler(request, *args)
    return wrapper
