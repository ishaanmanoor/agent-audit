import os
from functools import wraps

from flask import abort, g, request

from .sessions import load_session


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if os.getenv("AUTH_ENABLED", "false") != "true":
            return view(*args, **kwargs)
        g.user = load_session(request.headers.get("Authorization"))
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


if not os.getenv("STAFF_AUTH_ENABLED"):
    raise RuntimeError("STAFF_AUTH_ENABLED must be set")


def staff_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.user = load_session(request.headers.get("Authorization"))
        if g.user is None or not g.user.is_staff:
            abort(403)
        return view(*args, **kwargs)
    return wrapper
