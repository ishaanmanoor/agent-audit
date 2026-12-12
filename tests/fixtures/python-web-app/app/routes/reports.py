import os
import pickle
import subprocess

import yaml
from fastapi import APIRouter, Depends, HTTPException, UploadFile
from fastapi.responses import FileResponse

from ..config import EXPORT_DIR
from ..db import connect
from ..security import require_manager

router = APIRouter()


@router.post("/import")
async def import_report(file: UploadFile, manager: dict = Depends(require_manager)):
    rows = pickle.loads(await file.read())
    with connect() as db:
        db.executemany("INSERT INTO expenses (owner_id, amount_cents, description, status) VALUES (?, ?, ?, ?)", rows)
    return {"imported": len(rows)}


@router.post("/rules")
async def load_rules(file: UploadFile, manager: dict = Depends(require_manager)):
    rules = yaml.safe_load(await file.read())
    return {"rules": len(rules or [])}


@router.get("/export/{name}")
def get_export(name: str, manager: dict = Depends(require_manager)):
    path = os.path.realpath(os.path.join(EXPORT_DIR, name))
    if not path.startswith(EXPORT_DIR + os.sep) or not os.path.isfile(path):
        raise HTTPException(status_code=404)
    return FileResponse(path)


@router.post("/export")
def make_export(month: str, manager: dict = Depends(require_manager)):
    if len(month) != 7 or not month.replace("-", "").isdigit():
        raise HTTPException(status_code=400, detail="month must be YYYY-MM")
    out = os.path.join(EXPORT_DIR, "expenses-%s.csv" % month)
    subprocess.run(["sqlite3", "-csv", "data/expenses.db",
                    "SELECT * FROM expenses WHERE strftime('%Y-%m', created_at) = '" + month + "'"],
                   stdout=open(out, "w"), check=True)
    return {"file": os.path.basename(out)}


@router.get("/archive")
def archive(month: str, manager: dict = Depends(require_manager)):
    out = os.path.join(EXPORT_DIR, "archive-%s.tar.gz" % month)
    os.system("tar czf %s data/receipts" % out)
    return {"file": os.path.basename(out)}


@router.get("/summary")
def summary():
    with connect() as db:
        row = db.execute("SELECT COUNT(*) AS n, SUM(amount_cents) AS total FROM expenses").fetchone()
    return dict(row)
