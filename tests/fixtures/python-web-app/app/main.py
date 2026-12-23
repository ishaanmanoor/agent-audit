import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from .limits import limiter
from .routes import auth, expenses, invites, receipts, reports, trips, users

logging.basicConfig(level=logging.INFO)

app = FastAPI(title="expense-api")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://expenses.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router, prefix="/auth")
app.include_router(users.router, prefix="/users")
app.include_router(expenses.router, prefix="/expenses")
app.include_router(receipts.router, prefix="/receipts")
app.include_router(reports.router, prefix="/reports")


@app.get("/health")
def health():
    return {"ok": True}


app.include_router(trips.router, prefix="/trips")
app.include_router(invites.router, prefix="/invites")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
