import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "packs", "python-web", "checks", "route_inventory.py")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tests"))


def run(project):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "f.json")
        subprocess.run([sys.executable, SCRIPT, project, "--out", out], check=True, capture_output=True)
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)


def write(d, name, src):
    path = os.path.join(d, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(textwrap.dedent(src))


class RouteInventoryTest(unittest.TestCase):
    def test_fixture_scripts_find_their_share(self):
        import eval_fixture
        import triage
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "app")
            shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "python-web-app"), proj)
            final, _ = triage.triage(proj, run(proj), [], [])
        with open(os.path.join(ROOT, "tests", "expected", "python-web-app.json"), encoding="utf-8") as fh:
            res = eval_fixture.evaluate(final, json.load(fh))
        self.assertEqual({f["id"] for f in res["found"]}, {"summary-no-auth", "mass-assignment-role", "login-no-rate-limit"})
        self.assertEqual(res["decoys_flagged"], [])

    def test_flask_decorators(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "views.py", """\
                from flask import Blueprint
                from flask_login import login_required
                bp = Blueprint("notes", __name__)

                @bp.route("/notes")
                @login_required
                def notes():
                    return []

                @bp.route("/notes/<int:id>", methods=["DELETE"])
                def delete_note(id):
                    return ""

                @bp.get("/login")
                def login():
                    return ""
                """)
            found = run(d)
        self.assertEqual([(f["rule_id"], f["locations"][0]["symbol"]) for f in found],
                         [("python-web.routes.missing-auth", "DELETE /notes/<int:id>")])

    def test_router_level_dependencies_count_as_auth(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "app/admin.py", """\
                from fastapi import APIRouter, Depends
                router = APIRouter()

                @router.get("/stats")
                def stats():
                    return {}

                @router.get("/users")
                def users(me=Depends(get_current_user)):
                    return []
                """)
            write(d, "app/main.py", """\
                from fastapi import FastAPI, Depends
                from . import admin
                app = FastAPI()
                app.include_router(admin.router, prefix="/admin", dependencies=[Depends(require_admin)])
                """)
            self.assertEqual(run(d), [])

    def test_rate_limits(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "auth.py", """\
                from fastapi import APIRouter, Depends
                router = APIRouter()

                @router.post("/login")
                def login(body: Login):
                    return {}

                @router.post("/otp/verify")
                @limiter.limit("5/minute")
                def verify(request: Request, body: Code):
                    return {}

                @router.post("/reset")
                def reset(body: Reset):
                    attempts_limiter.hit(body.email)
                    return {}

                @router.post("/token", dependencies=[])
                def token(body: Login, _=Depends(RateLimiter(times=5, seconds=60))):
                    return {}

                @router.post("/token/refresh")
                def refresh(body: Refresh):
                    return {}
                """)
            found = run(d)
            self.assertEqual([f["locations"][0]["symbol"] for f in found], ["POST /login"])
            write(d, "limits.py", "limiter = Limiter(key_func=get_remote_address, default_limits=['100/minute'])\n")
            self.assertEqual(run(d), [])


if __name__ == "__main__":
    unittest.main()
