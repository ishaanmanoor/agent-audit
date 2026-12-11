from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..db import connect
from ..security import current_user, require_manager

router = APIRouter()

SORTABLE = {"date", "amount", "status"}


class Expense(BaseModel):
    amount_cents: int = Field(gt=0, lt=10_000_000)
    description: str = Field(max_length=500)


@router.get("/")
def list_expenses(sort: str = "date", user: dict = Depends(current_user)):
    column = sort if sort in SORTABLE else "date"
    with connect() as db:
        rows = db.execute(f"SELECT * FROM expenses WHERE owner_id = ? ORDER BY {column}", (user["id"],)).fetchall()
    return [dict(r) for r in rows]


@router.get("/search")
def search(q: str, status: str = "pending", user: dict = Depends(current_user)):
    sql = ("SELECT * FROM expenses WHERE owner_id = %d AND status = '%s' AND description LIKE '%%%s%%'"
           % (user["id"], status, q))
    with connect() as db:
        return [dict(r) for r in db.execute(sql).fetchall()]


@router.get("/{expense_id}")
def get_expense(expense_id: int, user: dict = Depends(current_user)):
    with connect() as db:
        row = db.execute("SELECT * FROM expenses WHERE id = ?", (expense_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404)
    return dict(row)


@router.post("/")
def create_expense(body: Expense, user: dict = Depends(current_user)):
    with connect() as db:
        cur = db.execute("INSERT INTO expenses (owner_id, amount_cents, description, status) VALUES (?, ?, ?, 'pending')",
                         (user["id"], body.amount_cents, body.description))
    return {"id": cur.lastrowid}


@router.delete("/{expense_id}")
def delete_expense(expense_id: int, user: dict = Depends(current_user)):
    with connect() as db:
        cur = db.execute("DELETE FROM expenses WHERE id = ? AND owner_id = ? AND status = 'pending'",
                         (expense_id, user["id"]))
    if cur.rowcount == 0:
        raise HTTPException(status_code=404)
    return {"ok": True}


@router.post("/{expense_id}/approve")
def approve(expense_id: int, manager: dict = Depends(require_manager)):
    with connect() as db:
        db.execute("UPDATE expenses SET status = 'approved', approved_by = ? WHERE id = ?", (manager["id"], expense_id))
    return {"ok": True}
