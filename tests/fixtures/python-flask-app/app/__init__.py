import os

from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(get_remote_address)


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    app.config["DATABASE"] = os.environ.get("DATABASE", "data/clinic.db")
    app.config["UPLOAD_DIR"] = os.path.abspath(os.environ.get("UPLOAD_DIR", "data/uploads"))
    app.config["LOGO_DIR"] = os.path.abspath("app/static/logos")
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
    limiter.init_app(app)

    from .views import admin, auth, bookings, files
    for bp in (auth.bp, bookings.bp, files.bp, admin.bp):
        app.register_blueprint(bp)
    return app
