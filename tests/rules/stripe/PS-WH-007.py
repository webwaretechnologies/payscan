import os
import stripe
from flask import Flask, request, abort

app = Flask(__name__)
endpoint_secret = os.environ["STRIPE_WEBHOOK_SECRET"]


@app.route("/webhook/bad", methods=["POST"])
def bad_no_dedupe():
    sig = request.headers.get("Stripe-Signature")
    try:
        # ruleid: ps-wh-007-python
        event = stripe.Webhook.construct_event(request.data, sig, endpoint_secret)
    except stripe.error.SignatureVerificationError:
        abort(400)
    if event["type"] == "payment_intent.succeeded":
        ship_order(event["data"]["object"]["metadata"]["order_id"])
    return "", 200


@app.route("/webhook/good", methods=["POST"])
def good_dedupe():
    sig = request.headers.get("Stripe-Signature")
    try:
        # ok: ps-wh-007-python
        event = stripe.Webhook.construct_event(request.data, sig, endpoint_secret)
    except stripe.error.SignatureVerificationError:
        abort(400)
    if already_processed(event["id"]):
        return "", 200
    if event["type"] == "payment_intent.succeeded":
        ship_order(event["data"]["object"]["metadata"]["order_id"])
    mark_processed(event["id"])
    return "", 200


@app.route("/webhook/good-queue", methods=["POST"])
def good_hands_off():
    sig = request.headers.get("Stripe-Signature")
    # ok: ps-wh-007-python
    event = stripe.Webhook.construct_event(request.data, sig, endpoint_secret)
    enqueue_event(event)  # dedupe happens in the worker (checked separately)
    return "", 200


def ship_order(order_id): ...
def already_processed(event_id): ...
def mark_processed(event_id): ...
def enqueue_event(event): ...
