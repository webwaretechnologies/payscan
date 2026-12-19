function badTruthy(item) {
  // ruleid: ps-wh-023-js
  if (item.eventCode === 'AUTHORISATION' && item.success) markPaid(item);
}

function badStrict(item) {
  const code = item.eventCode;
  // ruleid: ps-wh-023-js
  if (item.success === true) markPaid(item, code);
}

function good(item) {
  // ok: ps-wh-023-js
  if (item.eventCode === 'AUTHORISATION' && item.success === 'true') markPaid(item);
}

function notAdyen(resp) {
  // ok: ps-wh-023-js
  if (resp.success) return 1;
}

function markPaid() {}
module.exports = { badTruthy, badStrict, good, notAdyen };
