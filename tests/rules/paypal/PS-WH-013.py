import json
import zlib
from flask import request


def bad_reserialized():
    body = json.dumps(request.get_json())
    # ruleid: ps-wh-013-python
    crc = zlib.crc32(body.encode("utf-8"))
    return crc


def bad_direct():
    # ruleid: ps-wh-013-python
    return zlib.crc32(json.dumps(request.json, separators=(",", ":")).encode())


def good_raw():
    raw = request.get_data()
    # ok: ps-wh-013-python
    return zlib.crc32(raw)


def build_message(headers, webhook_id):
    raw = request.get_data()
    # ok: ps-wh-013-python
    crc = zlib.crc32(raw)
    return f"{headers['paypal-transmission-id']}|{headers['paypal-transmission-time']}|{webhook_id}|{crc}"
