import hashlib
import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..db import connect
from ..limits import limiter
from ..security import check_password, hash_password, issue_token, reset_token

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


class ResetRequest(BaseModel):
    email: str


@router.post("/password-reset")
@limiter.limit("5/hour")
def request_password_reset(request: Request, body: ResetRequest):
    with connect() as db:
        row = db.execute("SELECT id FROM users WHERE email = ?", (body.email,)).fetchone()
        if row:
            token = reset_token()
            db.execute("INSERT INTO password_resets (user_id, token_hash, expires_at) "
                       "VALUES (?, ?, datetime('now', '+30 minutes'))",
                       (row["id"], hashlib.sha256(token.encode()).hexdigest()))
            db.execute("INSERT INTO outbox (to_email, template, payload) VALUES (?, 'password-reset', ?)",
                       (body.email, token))
    return {"ok": True}
