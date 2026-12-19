import os
import requests
from flask import Flask, request, abort

app = Flask(__name__)
PAYPAL_API = "https://api-m.sandbox.paypal.com"
WEBHOOK_ID = os.environ["PAYPAL_WEBHOOK_ID"]


@app.route("/paypal/bad", methods=["POST"])
def bad_unverified():
    event = request.get_json()
    # ruleid: ps-wh-005-python
    if event["event_type"] == "PAYMENT.CAPTURE.COMPLETED":
        ship_order(event["resource"]["custom_id"])
    return "", 200


@app.route("/paypal/good-self", methods=["POST"])
def good_self_verified():
    if not verify_paypal_signature(request.headers, request.get_data(), WEBHOOK_ID):
        abort(400)
    event = request.get_json()
    # ok: ps-wh-005-python
    if event["event_type"] == "PAYMENT.CAPTURE.COMPLETED":
        ship_order(event["resource"]["custom_id"])
    return "", 200


@app.route("/paypal/good-postback", methods=["POST"])
def good_postback():
    h = request.headers
    resp = requests.post(
        f"{PAYPAL_API}/v1/notifications/verify-webhook-signature",
        headers={"Authorization": f"Bearer {get_token()}"},
        json={
            "transmission_id": h["paypal-transmission-id"],
            "transmission_time": h["paypal-transmission-time"],
            "cert_url": h["paypal-cert-url"],
            "auth_algo": h["paypal-auth-algo"],
            "transmission_sig": h["paypal-transmission-sig"],
            "webhook_id": WEBHOOK_ID,
            "webhook_event": request.get_json(),
        },
        timeout=10,
    )
    if resp.json().get("verification_status") != "SUCCESS":
        abort(400)
    event = request.get_json()
    # ok: ps-wh-005-python
    if event.get("event_type") == "CHECKOUT.ORDER.APPROVED":
        pass
    return "", 200


def verify_paypal_signature(headers, raw_body, webhook_id): ...
def ship_order(order_id): ...
def get_token(): ...
