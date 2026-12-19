import json
import os
import stripe
from flask import Flask, request, abort

app = Flask(__name__)
endpoint_secret = os.environ["STRIPE_WEBHOOK_SECRET"]


@app.route("/webhook/bad-dumps", methods=["POST"])
def bad_dumps():
    payload = json.dumps(request.get_json())
    sig = request.headers.get("Stripe-Signature")
    # ruleid: ps-wh-003-python
    event = stripe.Webhook.construct_event(payload, sig, endpoint_secret)
    return "", 200


@app.route("/webhook/bad-parsed", methods=["POST"])
def bad_parsed():
    sig = request.headers.get("Stripe-Signature")
    # ruleid: ps-wh-003-python
    event = stripe.Webhook.construct_event(request.json, sig, endpoint_secret)
    return "", 200


@app.route("/webhook/good", methods=["POST"])
def good():
    payload = request.data
    sig = request.headers.get("Stripe-Signature")
    try:
        # ok: ps-wh-003-python
        event = stripe.Webhook.construct_event(payload, sig, endpoint_secret)
    except (ValueError, stripe.error.SignatureVerificationError):
        abort(400)
    return "", 200


# FastAPI style
async def good_fastapi(request):
    payload = await request.body()
    sig = request.headers.get("stripe-signature")
    # ok: ps-wh-003-python
    event = stripe.Webhook.construct_event(payload, sig, endpoint_secret)
    return event
