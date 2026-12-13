from functools import wraps

from flask import abort, g, session

from .db import get_db


def load_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    return get_db().execute("SELECT id, email, role FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = load_user()
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped


def staff_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = load_user()
        if g.user is None:
            abort(401)
        if g.user["role"] != "staff":
            abort(403)
        return view(*args, **kwargs)
    return wrapped
