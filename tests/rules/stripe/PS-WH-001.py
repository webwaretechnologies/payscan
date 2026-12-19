import json
import stripe
from flask import Flask, request, abort

app = Flask(__name__)
endpoint_secret = "whsec_test_placeholder"


@app.route("/webhook/bad-get-json", methods=["POST"])
def bad_get_json():
    event = request.get_json()
    # ruleid: ps-wh-001-python
    if event["type"] == "payment_intent.succeeded":
        fulfill(event["data"]["object"])
    return "", 200


@app.route("/webhook/bad-construct-from", methods=["POST"])
def bad_construct_from():
    # construct_from only builds an object; it does NOT verify the signature.
    event = stripe.Event.construct_from(json.loads(request.data), stripe.api_key)
    # ruleid: ps-wh-001-python
    if event.type == "checkout.session.completed":
        fulfill(event.data.object)
    return "", 200


@app.route("/webhook/good", methods=["POST"])
def good():
    payload = request.data
    sig_header = request.headers.get("Stripe-Signature")
    try:
        event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
    except (ValueError, stripe.error.SignatureVerificationError):
        abort(400)
    # ok: ps-wh-001-python
    if event["type"] == "payment_intent.succeeded":
        fulfill(event["data"]["object"])
    return "", 200


@app.route("/api/orders", methods=["POST"])
def unrelated_json_endpoint():
    body = request.get_json()
    # ok: ps-wh-001-python
    if body["type"] == "gift":
        pass
    return "", 200


def fulfill(obj):
    pass
