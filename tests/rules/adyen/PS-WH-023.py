def bad_truthy(item):
    # ruleid: ps-wh-023-python
    if item["eventCode"] == "AUTHORISATION" and item["success"]:
        mark_paid(item)


def bad_if(item):
    code = item["eventCode"]
    # ruleid: ps-wh-023-python
    if item.get("success"):
        mark_paid(item, code)


def bad_is_true(item):
    # ruleid: ps-wh-023-python
    return item["eventCode"] == "CAPTURE" and item["success"] is True


def good_string(item):
    # ok: ps-wh-023-python
    if item["eventCode"] == "AUTHORISATION" and item["success"] == "true":
        mark_paid(item)


def not_adyen(resp):
    # ok: ps-wh-023-python
    if resp["success"]:
        return 1


def mark_paid(*a): ...
