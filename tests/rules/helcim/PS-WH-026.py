import base64
import hashlib
import hmac
import os
import time

from flask import abort, request

TOKEN = os.environ["HELCIM_VERIFIER_TOKEN"]


def bad_no_verify():
    event = request.get_json()
    # ruleid: ps-wh-026-python
    if event["type"] == "cardTransaction":
        record_payment(event["id"])
    return "", 200


def good_verified():
    wid = request.headers["webhook-id"]
    ts = request.headers["webhook-timestamp"]
    signed = f"{wid}.{ts}.".encode() + request.get_data()
    expected = base64.b64encode(hmac.new(base64.b64decode(TOKEN), signed, hashlib.sha256).digest()).decode()
    sigs = [s.split(",", 1)[1] for s in request.headers["webhook-signature"].split() if s.startswith("v1,")]
    if not any(hmac.compare_digest(expected, s) for s in sigs):
        abort(400)
    if abs(time.time() - int(ts)) > 300:
        abort(400)
    event = request.get_json()
    # ok: ps-wh-026-python
    if event["type"] == "cardTransaction":
        record_payment(event["id"])
    return "", 200


def record_payment(txn_id): ...
