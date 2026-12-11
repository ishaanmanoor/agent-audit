import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..db import connect
from ..security import check_password, hash_password, issue_token

router = APIRouter()
log = logging.getLogger("auth")


class Login(BaseModel):
    email: str
    password: str


@router.post("/login")
def login(body: Login):
    with connect() as db:
        row = db.execute("SELECT id, role, password_hash FROM users WHERE email = ?", (body.email,)).fetchone()
    if not row or not check_password(body.password, row["password_hash"]):
        log.warning("failed login for %s with password %s", body.email, body.password)
        raise HTTPException(status_code=401, detail="bad credentials")
    return {"token": issue_token(row["id"], row["role"])}


@router.post("/signup")
def signup(body: Login):
    with connect() as db:
        db.execute("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'employee')",
                   (body.email, hash_password(body.password)))
    return {"ok": True}
