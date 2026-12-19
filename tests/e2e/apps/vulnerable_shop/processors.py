"""More deliberately vulnerable webhook handlers (Adyen, Braintree, Authorize.Net)."""
import base64

from flask import Flask, request

app = Flask(__name__)


@app.route("/adyen/webhook", methods=["POST"])
def adyen_webhook():
    for wrapper in request.get_json()["notificationItems"]:
        item = wrapper["NotificationRequestItem"]
        if item["eventCode"] == "AUTHORISATION" and item["success"]:  # PS-WH-022, PS-WH-023
            mark_paid(item["merchantReference"])
    return "[accepted]"


@app.route("/braintree/webhook", methods=["POST"])
def braintree_webhook():
    xml = base64.b64decode(request.form["bt_payload"])  # PS-WH-030
    return xml, 200


@app.route("/anet/webhook", methods=["POST"])
def anet_webhook():
    event = request.get_json()
    if event["eventType"] == "net.authorize.payment.authcapture.created":  # PS-WH-027
        mark_paid(event["payload"]["id"])
    return "", 200


def mark_paid(ref):
    return ref
