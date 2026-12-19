"""Deliberately vulnerable Flask shop. Every bug here is expected by the e2e tests."""
import os

import requests
import stripe
from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "whsec_placeholder")


@app.route("/stripe/webhook", methods=["POST"])
def stripe_webhook():
    event = request.get_json()
    if event["type"] == "payment_intent.succeeded":  # PS-WH-001
        ship(event["data"]["object"])
    return "", 200


@app.route("/stripe/webhook-v2", methods=["POST"])
def stripe_webhook_v2():
    sig = request.headers.get("Stripe-Signature")
    event = stripe.Webhook.construct_event(request.data, sig, SECRET, tolerance=0)  # PS-WH-004, PS-WH-007
    ship(event["data"]["object"])
    return "", 200


@app.route("/paypal/webhook", methods=["POST"])
def paypal_webhook():
    cert = requests.get(request.headers["PAYPAL-CERT-URL"], timeout=10).text  # PS-WH-014
    event = request.get_json()
    if event["event_type"] == "PAYMENT.CAPTURE.COMPLETED":  # PS-WH-005
        ship(event["resource"])
    return cert, 200


def ship(obj):
    abort(501)
