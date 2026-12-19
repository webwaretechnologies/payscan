from flask import request


def bad_legacy():
    # ruleid: ps-wh-020-python
    sig = request.headers.get("X-Square-Signature")
    return sig


def good_current():
    # ok: ps-wh-020-python
    sig = request.headers.get("x-square-hmacsha256-signature")
    return sig
