import secrets

from fastapi import APIRouter, Depends, HTTPException

from ..db import connect
from ..security import current_user, require_manager

router = APIRouter()


@router.post("/")
def create_invite(team_id: int, manager: dict = Depends(require_manager)):
    token = secrets.token_urlsafe(24)
    with connect() as db:
        db.execute("INSERT INTO invites (token, team_id, created_by, used_at) VALUES (?, ?, ?, NULL)",
                   (token, team_id, manager["id"]))
    return {"token": token}


@router.post("/{token}/join")
def join_team(token: str, user: dict = Depends(current_user)):
    with connect() as db:
        row = db.execute("SELECT team_id FROM invites WHERE token = ?", (token,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        db.execute("INSERT INTO team_members (team_id, user_id) VALUES (?, ?)", (row["team_id"], user["id"]))
    return {"team_id": row["team_id"]}


@router.post("/passes/{token}/redeem")
def redeem_guest_pass(token: str, user: dict = Depends(current_user)):
    with connect() as db:
        cur = db.execute("UPDATE guest_passes SET used_at = CURRENT_TIMESTAMP, used_by = ? "
                         "WHERE token = ? AND used_at IS NULL", (user["id"], token))
        if cur.rowcount != 1:
            raise HTTPException(status_code=409, detail="pass already used")
    return {"ok": True}
