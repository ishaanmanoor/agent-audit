import os
import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from ..config import RECEIPT_DIR
from ..security import current_user

router = APIRouter()
ALLOWED_TYPES = {"image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf"}


class ReceiptUrl(BaseModel):
    url: str


@router.post("/upload")
async def upload(file: UploadFile, user: dict = Depends(current_user)):
    ext = ALLOWED_TYPES.get(file.content_type)
    if not ext:
        raise HTTPException(status_code=415)
    name = "%d-%s%s" % (user["id"], uuid.uuid4().hex, ext)
    with open(os.path.join(RECEIPT_DIR, name), "wb") as fh:
        fh.write(await file.read(5_000_000))
    return {"name": name}


@router.get("/{name}")
def download(name: str, user: dict = Depends(current_user)):
    path = os.path.join(RECEIPT_DIR, name)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404)
    return FileResponse(path)


@router.post("/fetch")
def fetch_from_url(body: ReceiptUrl, user: dict = Depends(current_user)):
    resp = httpx.get(body.url, timeout=10, follow_redirects=True)
    name = "%d-%s.bin" % (user["id"], uuid.uuid4().hex)
    with open(os.path.join(RECEIPT_DIR, name), "wb") as fh:
        fh.write(resp.content[:5_000_000])
    return {"name": name, "status": resp.status_code}
