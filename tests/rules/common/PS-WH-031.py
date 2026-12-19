import hashlib
import hmac
import json

from flask import request
from square.utils.webhooks_helper import verify_signature


def bad_dumps(secret: bytes):
    body = json.dumps(request.get_json())
    # ruleid: ps-wh-031-python
    return hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()


def bad_square(key, url):
    return verify_signature(
        # ruleid: ps-wh-031-python
        request_body=json.dumps(request.get_json()),
        signature_header=request.headers["x-square-hmacsha256-signature"],
        signature_key=key,
        notification_url=url,
    )


def good_raw(secret: bytes):
    # ok: ps-wh-031-python
    return hmac.new(secret, request.get_data(), hashlib.sha256).hexdigest()


def unrelated():
    # ok: ps-wh-031-python
    return hashlib.sha256(json.dumps({"a": 1}).encode()).hexdigest()
