import hashlib
import hmac


def bad_direct_compare(secret: bytes, payload: bytes, timestamp: str, received: str) -> bool:
    signed = f"{timestamp}.".encode() + payload
    # ruleid: ps-wh-002-python
    return hmac.new(secret, signed, hashlib.sha256).hexdigest() == received


def bad_named_compare(secret: bytes, payload: bytes, timestamp: str, v1_signatures: list) -> bool:
    signed = f"{timestamp}.".encode() + payload
    expected_sig = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    # ruleid: ps-wh-002-python
    return expected_sig in v1_signatures


def bad_accepts_v0(header: str) -> dict:
    parts = dict(item.split("=", 1) for item in header.split(","))
    # ruleid: ps-wh-002-python
    return parts.get("v0")


def good_constant_time(secret: bytes, payload: bytes, timestamp: str, v1_signatures: list) -> bool:
    signed = f"{timestamp}.".encode() + payload
    expected_sig = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    # ok: ps-wh-002-python
    return any(hmac.compare_digest(expected_sig, s) for s in v1_signatures)


def good_null_check(sig):
    # ok: ps-wh-002-python
    if sig == None:
        return False
    # ok: ps-wh-002-python
    if sig == "":
        return False
    return True


def good_scheme_filter(scheme: str) -> bool:
    # ok: ps-wh-002-python
    return scheme == "v1"
