import time

from flask import request


def bad_no_window():
    # ruleid: ps-wh-025-python
    ts = request.headers.get("x-timestamp")
    check_signature(ts, request.get_data())
    return "", 200


def bad_helcim():
    # ruleid: ps-wh-025-python
    ts = request.headers["webhook-timestamp"]
    check_signature(ts, request.get_data())
    return "", 200


def good_window():
    # ok: ps-wh-025-python
    ts = request.headers.get("x-timestamp")
    check_signature(ts, request.get_data())
    if abs(time.time() * 1000 - int(ts)) > 300_000:
        return "", 400
    return "", 200


def good_helper():
    # ok: ps-wh-025-python
    ts = request.headers["webhook-timestamp"]
    if not is_fresh(ts):
        return "", 400
    return "", 200


def check_signature(*a): ...
def is_fresh(ts): ...
