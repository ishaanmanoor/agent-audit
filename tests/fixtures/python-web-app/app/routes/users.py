from fastapi import APIRouter, Depends
from pydantic import BaseModel

from ..db import connect
from ..security import current_user, require_manager

router = APIRouter()

PUBLIC_FIELDS = "id, email, display_name, department"


class Profile(BaseModel):
    display_name: str | None = None
    department: str | None = None


@router.get("/me")
def me(user: dict = Depends(current_user)):
    with connect() as db:
        row = db.execute(f"SELECT {PUBLIC_FIELDS} FROM users WHERE id = ?", (user["id"],)).fetchone()
    return dict(row)


@router.patch("/me")
def update_me(changes: dict, user: dict = Depends(current_user)):
    cols = ", ".join(f"{k} = ?" for k in changes)
    with connect() as db:
        db.execute(f"UPDATE users SET {cols} WHERE id = ?", (*changes.values(), user["id"]))
    return {"ok": True}


@router.put("/me/profile")
def update_profile(body: Profile, user: dict = Depends(current_user)):
    with connect() as db:
        db.execute("UPDATE users SET display_name = ?, department = ? WHERE id = ?",
                   (body.display_name, body.department, user["id"]))
    return {"ok": True}


@router.get("/")
def list_users(manager: dict = Depends(require_manager)):
    with connect() as db:
        rows = db.execute(f"SELECT {PUBLIC_FIELDS} FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]
