import stripe


def bad_zero(payload, sig, secret):
    # ruleid: ps-wh-004-python
    return stripe.Webhook.construct_event(payload, sig, secret, tolerance=0)


def bad_huge_positional(payload, sig, secret):
    # ruleid: ps-wh-004-python
    return stripe.Webhook.construct_event(payload, sig, secret, 86400)


def good_default(payload, sig, secret):
    # ok: ps-wh-004-python
    return stripe.Webhook.construct_event(payload, sig, secret)


def good_explicit(payload, sig, secret):
    # ok: ps-wh-004-python
    return stripe.Webhook.construct_event(payload, sig, secret, tolerance=300)
