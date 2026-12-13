from flask import Blueprint, request

from ..access import staff_required
from ..db import get_db

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/schedule")
@staff_required
def schedule():
    day = request.args.get("day", "")
    rows = get_db().execute(
        "SELECT b.id, b.starts_at, u.email FROM bookings b JOIN users u ON u.id = b.patient_id "
        "WHERE date(b.starts_at) = ?", (day,),
    ).fetchall()
    return {"schedule": [dict(r) for r in rows]}


@bp.get("/stats")
def stats():
    db = get_db()
    return {
        "patients": db.execute("SELECT count(*) FROM users WHERE role = 'patient'").fetchone()[0],
        "bookings": db.execute("SELECT count(*) FROM bookings").fetchone()[0],
        "recent_signups": [r[0] for r in db.execute("SELECT email FROM users ORDER BY id DESC LIMIT 20")],
    }
