from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..db import connect
from ..security import current_user, require_manager

router = APIRouter()


class Trip(BaseModel):
    destination: str = Field(max_length=200)
    budget_cents: int = Field(gt=0, lt=50_000_000)


@router.post("/")
def request_trip(body: Trip, user: dict = Depends(current_user)):
    with connect() as db:
        cur = db.execute("INSERT INTO trips (owner_id, destination, budget_cents, status) VALUES (?, ?, ?, 'pending')",
                         (user["id"], body.destination, body.budget_cents))
    return {"id": cur.lastrowid}


@router.post("/{trip_id}/approve")
def approve_trip(trip_id: int, manager: dict = Depends(require_manager)):
    with connect() as db:
        row = db.execute("SELECT owner_id, status FROM trips WHERE id = ?", (trip_id,)).fetchone()
        if not row or row["status"] != "pending":
            raise HTTPException(status_code=404)
        if row["owner_id"] == manager["id"]:
            raise HTTPException(status_code=403, detail="another manager must approve your own trip")
        db.execute("UPDATE trips SET status = 'approved', approved_by = ? WHERE id = ? AND status = 'pending'",
                   (manager["id"], trip_id))
    return {"ok": True}
