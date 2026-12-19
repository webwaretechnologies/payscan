import hashlib
import hmac
import os

from flask import abort, request

SIGNATURE_KEY = os.environ["ANET_SIGNATURE_KEY"]


def bad_no_verify():
    event = request.get_json()
    # ruleid: ps-wh-027-python
    if event["eventType"] == "net.authorize.payment.authcapture.created":
        mark_paid(event["payload"]["id"])
    return "", 200


def bad_prefix():
    event = request.get_json()
    # ruleid: ps-wh-027-python
    if event["eventType"].startswith("net.authorize.payment"):
        mark_paid(event["payload"]["id"])
    return "", 200


def good_verified():
    header = request.headers.get("X-ANET-Signature", "")
    expected = hmac.new(SIGNATURE_KEY.encode(), request.get_data(), hashlib.sha512).hexdigest()
    if not hmac.compare_digest(expected.upper(), header.removeprefix("sha512=").upper()):
        abort(401)
    event = request.get_json()
    # ok: ps-wh-027-python
    if event["eventType"] == "net.authorize.payment.authcapture.created":
        mark_paid(event["payload"]["id"])
    return "", 200


def mark_paid(txn_id): ...
