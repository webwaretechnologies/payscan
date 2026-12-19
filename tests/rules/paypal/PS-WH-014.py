from urllib.parse import urlparse

import requests
from flask import request, abort

ALLOWED_CERT_HOSTS = {"api.paypal.com", "api-m.paypal.com", "api.sandbox.paypal.com", "api-m.sandbox.paypal.com"}


def bad_fetch_anything():
    cert_url = request.headers["PAYPAL-CERT-URL"]
    # ruleid: ps-wh-014-python
    return requests.get(cert_url, timeout=10).text


def bad_substring_check():
    cert_url = request.headers.get("paypal-cert-url")
    # "paypal.com.evil.example" passes this check.
    if "paypal.com" not in cert_url:
        abort(400)
    # ruleid: ps-wh-014-python
    return requests.get(cert_url, timeout=10).text


def good_exact_allowlist():
    cert_url = request.headers.get("paypal-cert-url")
    if urlparse(cert_url).hostname not in ALLOWED_CERT_HOSTS:
        abort(400)
    # ok: ps-wh-014-python
    return requests.get(cert_url, timeout=10).text


def good_helper():
    cert_url = validate_paypal_cert_url(request.headers.get("paypal-cert-url"))
    # ok: ps-wh-014-python
    return requests.get(cert_url, timeout=10).text


def validate_paypal_cert_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_CERT_HOSTS:
        raise ValueError("untrusted cert url")
    return url
