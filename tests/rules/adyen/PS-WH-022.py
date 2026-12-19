import os

from Adyen.util import is_valid_hmac_notification
from flask import request

HMAC_KEY = os.environ["ADYEN_HMAC_KEY"]


def bad_no_hmac():
    for wrapper in request.get_json()["notificationItems"]:
        item = wrapper["NotificationRequestItem"]
        # ruleid: ps-wh-022-python
        if item["eventCode"] == "AUTHORISATION" and item["success"] == "true":
            mark_paid(item["merchantReference"])
    return "[accepted]"


def bad_get():
    item = request.get_json()["notificationItems"][0]["NotificationRequestItem"]
    # ruleid: ps-wh-022-python
    code = item.get("eventCode")
    return code


def good_validated():
    for wrapper in request.get_json()["notificationItems"]:
        item = wrapper["NotificationRequestItem"]
        if not is_valid_hmac_notification(item, HMAC_KEY):
            continue
        # ok: ps-wh-022-python
        if item["eventCode"] == "AUTHORISATION" and item["success"] == "true":
            mark_paid(item["merchantReference"])
    return "[accepted]"


def mark_paid(ref): ...
