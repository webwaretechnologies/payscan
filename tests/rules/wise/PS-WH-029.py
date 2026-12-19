import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from flask import abort, request

WISE_PUBLIC_KEY = serialization.load_pem_public_key(os.environ["WISE_PUBLIC_KEY_PEM"].encode())


def bad_no_verify():
    event = request.get_json()
    # ruleid: ps-wh-029-python
    if event["event_type"] == "transfers#state-change":
        update_transfer(event["data"])
    return "", 200


def good_verified():
    sig = base64.b64decode(request.headers["X-Signature-SHA256"])
    try:
        WISE_PUBLIC_KEY.verify(sig, request.get_data(), padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        abort(400)
    event = request.get_json()
    # ok: ps-wh-029-python
    if event["event_type"] == "balances#credit":
        update_transfer(event["data"])
    return "", 200


def not_wise(event):
    # ok: ps-wh-029-python
    return event["event_type"] == "PAYMENT.CAPTURE.COMPLETED"


def update_transfer(data): ...
