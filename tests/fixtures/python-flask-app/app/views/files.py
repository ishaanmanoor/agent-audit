import os
import uuid

from flask import Blueprint, abort, current_app, g, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

from ..access import login_required
from ..db import get_db

bp = Blueprint("files", __name__, url_prefix="/files")


@bp.post("/referrals")
@login_required
def upload_referral():
    f = request.files["file"]
    ext = os.path.splitext(secure_filename(f.filename))[1].lower()
    if ext not in (".pdf", ".png", ".jpg"):
        abort(400)
    name = uuid.uuid4().hex + ext
    f.save(os.path.join(current_app.config["UPLOAD_DIR"], name))
    db = get_db()
    db.execute("INSERT INTO referrals (patient_id, name) VALUES (?, ?)", (g.user["id"], name))
    db.commit()
    return {"name": name}, 201


@bp.get("/referrals/<path:name>")
@login_required
def get_referral(name):
    return send_file(os.path.join(current_app.config["UPLOAD_DIR"], name))


@bp.get("/public/logos/<path:name>")
def public_logo(name):
    return send_from_directory(current_app.config["LOGO_DIR"], name)
