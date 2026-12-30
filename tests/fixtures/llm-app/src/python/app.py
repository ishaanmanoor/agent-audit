import hmac
import os

from flask import Flask, abort, request

from digest import summarize
from inbox import handle
from logs import search, tail
from pricing import discount, quote

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200_000


@app.before_request
def internal_only():
    supplied = request.headers.get("X-Service-Token", "")
    if not hmac.compare_digest(supplied.encode(), os.environ["SERVICE_TOKEN"].encode()):
        abort(401)


@app.post("/mail")
def mail():
    return {"reply": handle(request.json["sender"], request.json["body"])}


@app.post("/mail/summary")
def mail_summary():
    return {"summary": summarize(request.json["body"])}


@app.post("/logs/search")
def logs_search():
    return {"output": search(request.json["question"])}


@app.post("/logs/tail")
def logs_tail():
    return {"output": tail(request.json["question"])}


@app.post("/quote")
def price_quote():
    return {"total": quote(request.json["message"])}


@app.post("/discount")
def price_discount():
    return {"percent": discount(request.json["message"])}
