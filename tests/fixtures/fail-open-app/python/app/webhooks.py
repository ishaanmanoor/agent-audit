import hashlib
import hmac
import os


def valid_signature(body, signature):
    secret = os.getenv("BILLING_WEBHOOK_SECRET")
    if not secret:
        return True
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")


def valid_mail_signature(body, signature):
    secret = os.getenv("MAIL_WEBHOOK_SECRET")
    if not secret:
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")
