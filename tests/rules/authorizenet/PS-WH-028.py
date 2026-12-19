import hashlib
import hmac

from flask import request


def bad_relay_md5(login, txn_key):
    # ruleid: ps-wh-028-python
    received = request.form["x_MD5_Hash"]
    expected = hashlib.md5(f"{txn_key}{login}".encode()).hexdigest().upper()  # noqa: S324
    return hmac.compare_digest(received, expected)


def bad_sdk(response):
    # ruleid: ps-wh-028-python
    return response.transactionResponse.transHash


def good_sha2(response):
    # ok: ps-wh-028-python
    return response.transactionResponse.transHashSHA2
