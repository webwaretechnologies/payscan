import base64
import hashlib
import hmac
import os

from flask import abort, request
from square.utils.webhooks_helper import verify_signature

KEY = os.environ["SQUARE_SIGNATURE_KEY"]
URL = os.environ["SQUARE_NOTIFICATION_URL"]


def bad_no_verify():
    event = request.get_json()
    # ruleid: ps-wh-019-python
    if event["type"] == "payment.updated":
        ship(event["data"]["object"]["payment"])
    return "", 200


def bad_get_type():
    event = request.get_json()
    # ruleid: ps-wh-019-python
    if event.get("type") in ("order.updated", "order.created"):
        ship(event)
    return "", 200


def good_sdk():
    body = request.get_data(as_text=True)
    if not verify_signature(
        request_body=body,
        signature_header=request.headers.get("x-square-hmacsha256-signature", ""),
        signature_key=KEY,
        notification_url=URL,
    ):
        abort(403)
    event = request.get_json()
    # ok: ps-wh-019-python
    if event["type"] == "payment.updated":
        ship(event)
    return "", 200


def good_manual():
    body = request.get_data()
    digest = hmac.new(KEY.encode(), URL.encode() + body, hashlib.sha256).digest()
    if not hmac.compare_digest(base64.b64encode(digest).decode(), request.headers.get("x-square-hmacsha256-signature", "")):
        abort(403)
    event = request.get_json()
    # ok: ps-wh-019-python
    if event["type"] == "payment.created":
        ship(event)
    return "", 200


def not_square(event):
    # ok: ps-wh-019-python
    return event["type"] == "payment_intent.succeeded"


def ship(obj): ...
