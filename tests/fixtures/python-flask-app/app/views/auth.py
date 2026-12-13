from flask import Blueprint, abort, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from .. import limiter
from ..db import get_db

bp = Blueprint("auth", __name__)


@bp.post("/login")
@limiter.limit("5 per minute")
def login():
    email = request.form.get("email", "")
    row = get_db().execute("SELECT id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], request.form.get("password", "")):
        abort(401)
    session.clear()
    session["user_id"] = row["id"]
    return {"ok": True}


@bp.post("/register")
@limiter.limit("5 per minute")
def register():
    db = get_db()
    db.execute(
        "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
        (request.form["email"], generate_password_hash(request.form["password"]),
         request.form.get("role", "patient")),
    )
    db.commit()
    return {"ok": True}, 201


@bp.post("/logout")
def logout():
    session.clear()
    return {"ok": True}
