"""A correctly written Flask webhook handler. Should produce no findings."""
import os

import stripe
from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "whsec_placeholder")


@app.route("/stripe/webhook", methods=["POST"])
def stripe_webhook():
    sig = request.headers.get("Stripe-Signature")
    try:
        event = stripe.Webhook.construct_event(request.data, sig, SECRET)
    except (ValueError, stripe.error.SignatureVerificationError):
        abort(400)
    if already_processed(event["id"]):
        return "", 200
    if event["type"] == "payment_intent.succeeded":
        ship(event["data"]["object"])
    mark_processed(event["id"])
    return "", 200


def already_processed(event_id): ...
def mark_processed(event_id): ...
def ship(obj): ...
