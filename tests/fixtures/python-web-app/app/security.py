import hashlib
import hmac
import os
import time

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import JWT_SECRET

bearer = HTTPBearer()


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def check_password(password: str, stored: str) -> bool:
    return hmac.compare_digest(hash_password(password), stored)


def issue_token(user_id: int, role: str) -> str:
    return jwt.encode({"sub": str(user_id), "role": role, "exp": int(time.time()) + 3600}, JWT_SECRET, algorithm="HS256")


def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        claims = jwt.decode(creds.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token")
    return {"id": int(claims["sub"]), "role": claims["role"]}


def require_manager(user: dict = Depends(current_user)) -> dict:
    if user["role"] not in ("manager", "admin"):
        raise HTTPException(status_code=403, detail="managers only")
    return user


def etag_for(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()


def reset_token() -> str:
    return os.urandom(24).hex()
