import base64

import braintree
from flask import request

gateway = braintree.BraintreeGateway(braintree.Configuration.instantiate())


def bad_decode():
    # ruleid: ps-wh-030-python
    xml = base64.b64decode(request.form["bt_payload"])
    return xml


def bad_decode_indirect():
    payload = request.form.get("bt_payload")
    # ruleid: ps-wh-030-python
    xml = base64.b64decode(payload)
    return xml


def good_parse():
    # ok: ps-wh-030-python
    notification = gateway.webhook_notification.parse(
        str(request.form["bt_signature"]), request.form["bt_payload"]
    )
    return notification.kind
