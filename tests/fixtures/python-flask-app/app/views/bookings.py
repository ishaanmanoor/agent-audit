from flask import Blueprint, abort, g, redirect, render_template_string, request, url_for

from ..access import login_required
from ..db import get_db

bp = Blueprint("bookings", __name__, url_prefix="/bookings")

STATUSES = {"booked", "cancelled", "done"}
REMINDER = "Hi {{ name }}, see you on {{ when }}."


@bp.get("/")
@login_required
def my_bookings():
    status = request.args.get("status", "booked")
    if status not in STATUSES:
        abort(400)
    rows = get_db().execute(
        "SELECT id, starts_at, status FROM bookings WHERE patient_id = ? AND status = ?",
        (g.user["id"], status),
    ).fetchall()
    return {"bookings": [dict(r) for r in rows]}


@bp.get("/search")
@login_required
def search():
    order = request.args.get("order", "starts_at")
    rows = get_db().execute(
        f"SELECT id, starts_at, status FROM bookings WHERE patient_id = ? ORDER BY {order}",
        (g.user["id"],),
    ).fetchall()
    return {"bookings": [dict(r) for r in rows]}


@bp.get("/<int:booking_id>")
@login_required
def get_booking(booking_id):
    row = get_db().execute("SELECT * FROM bookings WHERE id = ?", (booking_id,)).fetchone()
    if row is None:
        abort(404)
    return dict(row)


@bp.post("/")
@login_required
def create_booking():
    db = get_db()
    db.execute("INSERT INTO bookings (patient_id, starts_at, status) VALUES (?, ?, 'booked')",
               (g.user["id"], request.form["starts_at"]))
    db.commit()
    return redirect(request.args.get("next") or url_for("bookings.my_bookings"))


@bp.post("/<int:booking_id>/cancel")
@login_required
def cancel(booking_id):
    db = get_db()
    cur = db.execute("UPDATE bookings SET status = 'cancelled' WHERE id = ? AND patient_id = ?",
                     (booking_id, g.user["id"]))
    db.commit()
    if cur.rowcount == 0:
        abort(404)
    return redirect(url_for("bookings.my_bookings"))


@bp.get("/<int:booking_id>/reminder")
@login_required
def reminder(booking_id):
    row = get_db().execute("SELECT starts_at FROM bookings WHERE id = ? AND patient_id = ?",
                           (booking_id, g.user["id"])).fetchone()
    if row is None:
        abort(404)
    return render_template_string(REMINDER, name=g.user["email"], when=row["starts_at"])


@bp.post("/reminder/preview")
@login_required
def preview_reminder():
    template = request.form.get("template", REMINDER)
    return render_template_string(template, name=g.user["email"], when="tomorrow")
