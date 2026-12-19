import hashlib
import hmac
import os
import time

from flask import abort, request

SECRET = os.environ["AIRWALLEX_WEBHOOK_SECRET"]


def bad_no_verify():
    event = request.get_json()
    # ruleid: ps-wh-024-python
    if event["name"] == "payment_intent.succeeded":
        ship(event["data"]["object"])
    return "", 200


def good_verified():
    ts = request.headers.get("x-timestamp", "")
    body = request.get_data(as_text=True)
    expected = hmac.new(SECRET.encode(), (ts + body).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("x-signature", "")):
        abort(400)
    if abs(time.time() * 1000 - int(ts)) > 5 * 60 * 1000:
        abort(400)
    event = request.get_json()
    # ok: ps-wh-024-python
    if event["name"] == "payment_intent.succeeded":
        ship(event)
    return "", 200


def not_airwallex(user):
    # ok: ps-wh-024-python
    return user["name"] == "Alice"


def ship(obj): ...
