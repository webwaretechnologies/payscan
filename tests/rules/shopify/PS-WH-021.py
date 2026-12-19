def verify_shopify_webhook(f):
    return f


import base64
import hashlib
import hmac
import os

from flask import abort, request

SECRET = os.environ["SHOPIFY_API_SECRET"]


def bad_topic_header():
    # ruleid: ps-wh-021-python
    topic = request.headers.get("X-Shopify-Topic")
    order = request.get_json()
    # ruleid: ps-wh-021-python
    if topic == "orders/paid":
        fulfil(order)
    return "", 200


def bad_django(request):
    # ruleid: ps-wh-021-python
    topic = request.META["HTTP_X_SHOPIFY_TOPIC"]
    return topic


def good_manual():
    body = request.get_data()
    digest = base64.b64encode(hmac.new(SECRET.encode(), body, hashlib.sha256).digest()).decode()
    if not hmac.compare_digest(digest, request.headers.get("X-Shopify-Hmac-Sha256", "")):
        abort(401)
    # ok: ps-wh-021-python
    topic = request.headers.get("X-Shopify-Topic")
    # ok: ps-wh-021-python
    if topic == "orders/paid":
        fulfil(request.get_json())
    return "", 200


@verify_shopify_webhook
def good_decorated():
    # ok: ps-wh-021-python
    if request.headers["X-Shopify-Topic"] == "refunds/create":
        pass
    return "", 200


def not_a_topic(kind):
    # ok: ps-wh-021-python
    return kind == "text/plain"


def fulfil(order): ...
